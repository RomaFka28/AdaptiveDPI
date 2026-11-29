//! Integration tests over real local Windows named pipes.
//!
//! The test process runs as an ordinary user: no service is installed, no
//! driver is loaded and no administrator rights are required. Every server owns
//! its own pipe name suffix so the tests stay isolated when run in parallel.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;

use adpi_ipc::{
    decode_frame, encode_frame, Command, PipeAcl, RecvFrame, Request, Response, PROTOCOL_VERSION,
};
use adpi_win::ipc_server::{
    current_user_sid, pipe_name, IpcServerError, PipeServer, PipeStopHandle, WindowsPipeClient,
    DEFAULT_MAX_INSTANCES,
};

type Handler = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

fn unique_name() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let sid = current_user_sid().expect("current user SID");
    format!(
        r"\\.\pipe\AdaptiveDPI.{sid}.test.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn echo(payload: &[u8]) -> Vec<u8> {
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
}

impl TestServer {
    fn start() -> Self {
        Self::start_with(Arc::new(echo))
    }

    fn start_with(handler: Handler) -> Self {
        let name = unique_name();
        let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
        let server = PipeServer::bind_with_name(&name, acl, DEFAULT_MAX_INSTANCES)
            .expect("pipe instance is created");
        let stop = server.stop_handle();
        let thread = thread::spawn(move || {
            let result = server.run(move |payload| handler(payload));
            if let Err(error) = &result {
                eprintln!("server error: {error:?}");
            }
            result
        });
        Self {
            name,
            stop: Some(stop),
            thread: Some(thread),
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
    let first_response = match first.recv_frame().expect("response frame") {
        RecvFrame::Frame(frame) => frame,
        other => panic!("expected a frame, got {other:?}"),
    };
    let first_response =
        Response::from_json(std::str::from_utf8(decode_frame(&first_response).unwrap()).unwrap())
            .unwrap();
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
        WindowsPipeClient::connect_name_timeout(
            &server.name,
            std::time::Duration::from_millis(100)
        )
        .is_err(),
        "the pipe is gone after shutdown"
    );
}

#[test]
fn pipe_names_must_be_local_named_pipes() {
    let acl = PipeAcl::new(current_user_sid().expect("current user SID")).expect("valid ACL");
    assert!(
        PipeServer::bind_with_name(r"\\.\pipe\AdaptiveDPI.test.invalid", acl.clone(), 2).is_ok()
    );
    assert!(PipeServer::bind_with_name(r"\\.\tcp\AdaptiveDPI", acl, 2).is_err());
}
