//! End-to-end IPC test: real local named pipes, real framing and the
//! production dispatch layer with a fake `App`. No service is installed and no
//! administrator rights are required.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;

use adpi_ipc::{decode_frame, encode_frame, PipeAcl, RecvFrame, Response, PROTOCOL_VERSION};
use adpi_service::app::{dispatch_payload_for, Authority};
use adpi_service::FakeApp;
use adpi_win::ipc_server::{
    current_user_sid, IpcServerError, PipeServer, PipeStopHandle, WindowsPipeClient,
    DEFAULT_MAX_INSTANCES,
};

fn unique_name() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!(
        r"\\.\pipe\AdaptiveDPI.{}.svc.{}.{}",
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
                let authority = Authority::from_admin(identity.may_mutate());
                dispatch_payload_for(app.as_ref(), payload, authority)
            })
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

fn send(client: &mut WindowsPipeClient, id: u64, command: &str) -> Response {
    let payload =
        format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":{id},"command":{command}}}"#);
    let frame = encode_frame(payload.as_bytes()).expect("frame fits");
    client.send_frame(&frame).expect("request is written");
    match client.recv_frame().expect("response frame") {
        RecvFrame::Frame(frame) => {
            let payload = decode_frame(&frame).expect("valid frame");
            Response::from_json(std::str::from_utf8(payload).expect("UTF-8 response"))
                .expect("valid response")
        }
        other => panic!("expected a frame, got {other:?}"),
    }
}

#[test]
fn dispatch_reaches_the_app_over_a_real_pipe() {
    let app = Arc::new(FakeApp::new());
    let server = TestServer::start(Arc::clone(&app));

    let mut client = server.client();
    let response = send(&mut client, 31, r#""status""#);

    assert_eq!(response.request_id, 31);
    assert!(response.result.is_ok());
    assert_eq!(app.calls(), vec!["status".to_owned()]);
}

#[test]
fn two_clients_are_isolated_and_one_disconnect_keeps_the_other_alive() {
    let app = Arc::new(FakeApp::new());
    let server = TestServer::start(Arc::clone(&app));

    {
        let mut first = server.client();
        assert_eq!(send(&mut first, 1, r#""doctor""#).request_id, 1);
    }
    assert!(
        !server.is_finished(),
        "service survives a client disconnect"
    );

    let mut second = server.client();
    assert_eq!(send(&mut second, 2, r#""status""#).request_id, 2);
    assert_eq!(app.calls(), vec!["doctor".to_owned(), "status".to_owned()]);

    // A single connection can pipeline two requests without losing correlation.
    assert_eq!(send(&mut second, 3, r#""pause""#).request_id, 3);
    assert_eq!(send(&mut second, 4, r#""resume""#).request_id, 4);
    assert!(!server.is_finished());
}
