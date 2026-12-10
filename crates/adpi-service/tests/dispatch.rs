//! Contract tests for the IPC dispatch layer.
//!
//! Every command reaches the `App` port, responses keep the request id of the
//! request they answer, and protocol failures are reported as structured
//! errors instead of panics or connection drops.

use adpi_ipc::{
    Command, ConfigCommand, DomainCommand, Request, Response, MAX_FRAME_SIZE, MAX_LOG_TAIL_LINES,
    PROTOCOL_VERSION,
};
use adpi_service::app::dispatch;
use adpi_service::app::dispatch_payload;
use adpi_service::FakeApp;

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

fn envelope(id: u64, command: &str) -> Vec<u8> {
    format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":{id},"command":{command}}}"#)
        .into_bytes()
}

fn decode(bytes: &[u8]) -> Response {
    let text = std::str::from_utf8(bytes).expect("response is UTF-8 JSON");
    Response::from_json(text).expect("response decodes")
}

fn error_code(bytes: &[u8]) -> String {
    decode(bytes)
        .result
        .expect_err("expected an error response")
        .code
}

#[test]
fn dispatch_correlates_every_command_request_id() {
    let app = FakeApp::new();
    let commands = vec![
        Command::Status,
        Command::Doctor,
        Command::Config(ConfigCommand::Validate),
        Command::Config(ConfigCommand::Apply("C:\\config".to_owned())),
        Command::Domains(DomainCommand::List),
        Command::Domains(DomainCommand::ListSelection {
            offset: 0,
            limit: 7,
        }),
        Command::Domains(DomainCommand::Add("example.com".to_owned())),
        Command::Domains(DomainCommand::Remove("example.com".to_owned())),
        Command::Pause,
        Command::Resume,
        Command::Probe("example.com".to_owned()),
        Command::LogTail { lines: 5 },
        Command::Shutdown,
    ];

    for (index, command) in commands.into_iter().enumerate() {
        let request_id = 100 + index as u64;
        let response = dispatch(&app, &request(request_id, command));
        assert_eq!(response.request_id, request_id);
        assert_eq!(response.version, PROTOCOL_VERSION);
        assert!(response.result.is_ok(), "command {index} must succeed");
        response
            .expect_for(request_id)
            .expect("response matches its request");
    }

    assert_eq!(app.calls().len(), 13);
}

#[test]
fn dispatch_routes_each_command_to_its_handler() {
    let app = FakeApp::new();

    let _ = dispatch(&app, &request(1, Command::Status));
    let _ = dispatch(&app, &request(2, Command::Doctor));
    let _ = dispatch(&app, &request(3, Command::Config(ConfigCommand::Validate)));
    let _ = dispatch(
        &app,
        &request(
            4,
            Command::Config(ConfigCommand::Apply("C:\\cfg".to_owned())),
        ),
    );
    let _ = dispatch(&app, &request(5, Command::Domains(DomainCommand::List)));
    let _ = dispatch(
        &app,
        &request(
            55,
            Command::Domains(DomainCommand::ListSelection {
                offset: 0,
                limit: 7,
            }),
        ),
    );
    let _ = dispatch(
        &app,
        &request(
            6,
            Command::Domains(DomainCommand::Add("one.example".to_owned())),
        ),
    );
    let _ = dispatch(
        &app,
        &request(
            7,
            Command::Domains(DomainCommand::Remove("one.example".to_owned())),
        ),
    );
    let _ = dispatch(&app, &request(8, Command::Pause));
    let _ = dispatch(&app, &request(9, Command::Resume));
    let _ = dispatch(&app, &request(10, Command::Probe("two.example".to_owned())));
    let _ = dispatch(&app, &request(11, Command::LogTail { lines: 7 }));
    let _ = dispatch(&app, &request(12, Command::Shutdown));

    assert_eq!(
        app.calls(),
        vec![
            "status".to_owned(),
            "doctor".to_owned(),
            "config_validate".to_owned(),
            "config_apply:C:\\cfg".to_owned(),
            "domains_list".to_owned(),
            "domains_list".to_owned(),
            "domains_add:one.example".to_owned(),
            "domains_remove:one.example".to_owned(),
            "pause".to_owned(),
            "resume".to_owned(),
            "probe:two.example".to_owned(),
            "log_tail:7".to_owned(),
            "shutdown".to_owned(),
        ]
    );
}

#[test]
fn app_errors_keep_code_and_request_id() {
    let app = FakeApp::new();
    let response = dispatch(
        &app,
        &request(77, Command::Probe("denied.example".to_owned())),
    );

    assert_eq!(response.request_id, 77);
    let error = response.result.expect_err("probe is rejected by the fake");
    assert_eq!(error.code, "probe_failed");
    assert!(!error.message.is_empty());
}

#[test]
fn payload_round_trips_a_successful_response() {
    let app = FakeApp::new();
    let payload = envelope(41, r#""status""#);

    let response = decode(&dispatch_payload(&app, &payload));

    assert_eq!(response.request_id, 41);
    assert_eq!(response.version, PROTOCOL_VERSION);
    assert!(response.result.is_ok());
    assert_eq!(app.calls(), vec!["status".to_owned()]);
}

#[test]
fn malformed_json_is_an_invalid_request_with_zero_id() {
    let app = FakeApp::new();
    let bytes = dispatch_payload(&app, b"{not json");

    assert_eq!(decode(&bytes).request_id, 0);
    assert_eq!(error_code(&bytes), "invalid_request");
    assert!(app.calls().is_empty());
}

#[test]
fn version_mismatch_keeps_the_request_id() {
    let app = FakeApp::new();
    let payload = br#"{"version":9,"request_id":42,"command":"status"}"#;

    let bytes = dispatch_payload(&app, payload);

    assert_eq!(decode(&bytes).request_id, 42);
    assert_eq!(error_code(&bytes), "version_mismatch");
    assert!(app.calls().is_empty());
}

#[test]
fn unknown_command_keeps_the_request_id() {
    let app = FakeApp::new();
    let payload = format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":5,"command":"explode"}}"#);

    let bytes = dispatch_payload(&app, payload.as_bytes());
    let response = decode(&bytes);

    assert_eq!(response.request_id, 5);
    assert_eq!(error_code(&bytes), "unknown_command");
    assert!(
        response
            .result
            .expect_err("unknown commands are rejected")
            .message
            .contains("unknown IPC command"),
        "unknown command must be explained"
    );
    assert!(app.calls().is_empty());
}

#[test]
fn oversized_payload_is_rejected_before_decoding() {
    let app = FakeApp::new();
    let bytes = dispatch_payload(&app, &vec![b'x'; MAX_FRAME_SIZE + 1]);

    assert_eq!(error_code(&bytes), "frame_too_large");
    assert_eq!(decode(&bytes).request_id, 0);
}

#[test]
fn oversized_log_tail_is_a_protocol_limit_error() {
    let app = FakeApp::new();
    let payload = format!(
        r#"{{"version":{PROTOCOL_VERSION},"request_id":3,"command":{{"log-tail":{{"lines":{}}}}}}}"#,
        MAX_LOG_TAIL_LINES + 1
    );

    let bytes = dispatch_payload(&app, payload.as_bytes());

    assert_eq!(error_code(&bytes), "limit_exceeded");
    assert_eq!(decode(&bytes).request_id, 3);
}

#[test]
fn concurrent_requests_keep_distinct_ids() {
    let app = FakeApp::new();
    let first = decode(&dispatch_payload(&app, &envelope(11, r#""status""#)));
    let second = decode(&dispatch_payload(&app, &envelope(22, r#""doctor""#)));

    assert_eq!(first.request_id, 11);
    assert_eq!(second.request_id, 22);
    first.expect_for(11).unwrap();
    second.expect_for(22).unwrap();
}

#[test]
fn oversized_response_is_replaced_by_a_structured_error() {
    let app = FakeApp::with_oversized_status();
    let payload = envelope(88, r#""status""#);

    let response = decode(&dispatch_payload(&app, &payload));

    assert_eq!(response.request_id, 88);
    assert_eq!(
        response.result.expect_err("response is too large").code,
        "response_too_large"
    );
}
