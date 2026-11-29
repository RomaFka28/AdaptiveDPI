//! Behaviour of the production `ServiceApp` behind the IPC dispatch layer.

use adpi_ipc::{Command, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_service::app::dispatch;
use adpi_service::ServiceApp;

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

#[test]
fn start_pause_resume_and_shutdown_follow_the_lifecycle() {
    let app = ServiceApp::new(Some(r"\\.\pipe\AdaptiveDPI.test".to_owned()));
    app.service_start().expect("service starts");

    let paused = dispatch(&app, &request(1, Command::Pause));
    assert!(paused.result.is_ok());
    assert_eq!(paused.result.unwrap()["paused"], serde_json::json!(true));

    let resumed = dispatch(&app, &request(2, Command::Resume));
    assert_eq!(
        resumed.result.unwrap()["state"],
        serde_json::json!("running")
    );

    let shutdown = dispatch(&app, &request(3, Command::Shutdown));
    assert_eq!(
        shutdown.result.unwrap()["status"],
        serde_json::json!("shutdown_requested")
    );
    assert!(app.shutdown_requested());
}

#[test]
fn domains_are_normalized_and_invalid_domains_are_rejected() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let added = dispatch(
        &app,
        &request(
            4,
            Command::Domains(DomainCommand::Add("Example.COM.".to_owned())),
        ),
    );
    assert_eq!(added.result.unwrap()["count"], serde_json::json!(1));

    let invalid = dispatch(
        &app,
        &request(
            5,
            Command::Domains(DomainCommand::Add("bad_domain".to_owned())),
        ),
    );
    assert_eq!(
        invalid.result.expect_err("invalid domain").code,
        "invalid_domain"
    );
}

#[test]
fn doctor_and_log_tail_report_local_state_without_a_driver() {
    let app = ServiceApp::new(Some(r"\\.\pipe\AdaptiveDPI.test".to_owned()));
    app.service_start().expect("service starts");

    let doctor = dispatch(&app, &request(6, Command::Doctor)).result.unwrap();
    assert_eq!(doctor["driver"]["status"], serde_json::json!("not_loaded"));
    assert_eq!(
        doctor["ipc"]["acl"],
        serde_json::json!("owner_sid+administrators")
    );

    let tail = dispatch(&app, &request(7, Command::LogTail { lines: 5 }))
        .result
        .unwrap();
    let lines = tail["lines"].as_array().expect("lines array");
    assert!(!lines.is_empty());
    assert!(lines[0].as_str().unwrap().starts_with("t="));
}
