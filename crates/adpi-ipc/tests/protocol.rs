//! Тесты версии, команд и корреляции IPC.

use adpi_ipc::proto::{Command, Request, PROTOCOL_VERSION};

#[test]
fn request_round_trips_every_command() {
    let commands = vec![
        Command::Status,
        Command::Doctor,
        Command::Config(adpi_ipc::proto::ConfigCommand::Validate),
        Command::Config(adpi_ipc::proto::ConfigCommand::Apply),
        Command::Domains(adpi_ipc::proto::DomainCommand::List),
        Command::Domains(adpi_ipc::proto::DomainCommand::Add(
            "example.com".to_owned(),
        )),
        Command::Domains(adpi_ipc::proto::DomainCommand::Remove(
            "example.com".to_owned(),
        )),
        Command::Pause,
        Command::Resume,
        Command::Probe("example.com".to_owned()),
        Command::LogTail { lines: 100 },
        Command::Shutdown,
    ];

    for command in commands {
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: 42,
            command,
        };
        let json = request.to_json().expect("request encodes");
        let decoded = Request::from_json(&json).expect("request decodes");
        assert_eq!(decoded, request);
    }
}

#[test]
fn version_mismatch_is_rejected() {
    let json = r#"{"version":2,"request_id":1,"command":"status"}"#;
    assert!(Request::from_json(json).is_err());
}

#[test]
fn unknown_command_is_rejected() {
    let json = r#"{"version":1,"request_id":1,"command":"future-command"}"#;
    assert!(Request::from_json(json).is_err());
}

#[test]
fn malformed_json_is_rejected() {
    assert!(Request::from_json("{not-json").is_err());
}

#[test]
fn response_preserves_request_correlation() {
    let response = adpi_ipc::proto::Response::success(99, serde_json::json!({"status":"ok"}));
    let decoded = adpi_ipc::proto::Response::from_json(&response.to_json().unwrap()).unwrap();
    assert_eq!(decoded.request_id, 99);
    assert_eq!(decoded.result.unwrap(), serde_json::json!({"status":"ok"}));
}
