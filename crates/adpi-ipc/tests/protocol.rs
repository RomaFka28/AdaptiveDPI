//! Тесты версии, команд и корреляции IPC.

use adpi_ipc::proto::{
    Command, ProtocolError, Request, Response, MAX_LOG_TAIL_LINES, PROTOCOL_VERSION,
};

#[test]
fn request_round_trips_every_command() {
    let commands = vec![
        Command::Status,
        Command::Doctor,
        Command::Config(adpi_ipc::proto::ConfigCommand::Validate),
        Command::Config(adpi_ipc::proto::ConfigCommand::Apply("config".to_owned())),
        Command::Domains(adpi_ipc::proto::DomainCommand::List),
        Command::Domains(adpi_ipc::proto::DomainCommand::ListSelection {
            offset: 0,
            limit: 64,
        }),
        Command::Domains(adpi_ipc::proto::DomainCommand::Add(
            "example.com".to_owned(),
        )),
        Command::Domains(adpi_ipc::proto::DomainCommand::Remove(
            "example.com".to_owned(),
        )),
        Command::Pause,
        Command::Resume,
        Command::AutoSwitch { enabled: true },
        Command::AutoSwitch { enabled: false },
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
fn selection_page_limit_is_validated_on_decode() {
    let json = r#"{"version":2,"request_id":1,"command":{"domains":{"list_selection":{"offset":0,"limit":0}}}}"#;
    assert!(matches!(
        Request::from_json(json),
        Err(ProtocolError::InvalidCommandShape(_))
    ));
    let json = r#"{"version":2,"request_id":1,"command":{"domains":{"list_selection":{"offset":0,"limit":65}}}}"#;
    assert!(matches!(
        Request::from_json(json),
        Err(ProtocolError::InvalidCommandShape(_))
    ));
    let json = r#"{"version":2,"request_id":1,"command":{"domains":{"list_selection":{"offset":0,"limit":64}}}}"#;
    assert!(Request::from_json(json).is_ok());
}

#[test]
fn selection_page_defaults_when_fields_are_omitted() {
    let json = r#"{"version":2,"request_id":1,"command":{"domains":{"list_selection":{}}}}"#;
    let request = Request::from_json(json).unwrap();
    assert_eq!(
        request.command,
        Command::Domains(adpi_ipc::proto::DomainCommand::ListSelection {
            offset: 0,
            limit: 64,
        })
    );
}

#[test]
fn version_mismatch_is_rejected_before_command_shape() {
    let json = r#"{"version":1,"request_id":1,"command":{"status":{}}}"#;
    assert!(matches!(
        Request::from_json(json),
        Err(ProtocolError::VersionMismatch { .. })
    ));
    assert!(serde_json::from_str::<Request>(json).is_err());
}

#[test]
fn legacy_config_apply_v1_is_rejected_as_version_mismatch() {
    let json = r#"{"version":1,"request_id":1,"command":{"config":"apply"}}"#;
    assert!(matches!(
        Request::from_json(json),
        Err(ProtocolError::VersionMismatch {
            expected: 2,
            actual: 1
        })
    ));
}

#[test]
fn config_apply_v2_wire_shape_is_stable() {
    let json = r#"{"version":2,"request_id":1,"command":{"config":{"apply":"config"}}}"#;
    let request = Request::from_json(json).unwrap();
    assert_eq!(
        request.command,
        Command::Config(adpi_ipc::proto::ConfigCommand::Apply("config".to_owned()))
    );
    assert_eq!(request.to_json().unwrap(), json);
}

#[test]
fn auto_switch_wire_shape_is_stable_and_explicit() {
    let json = r#"{"version":2,"request_id":1,"command":{"auto-switch":{"enabled":true}}}"#;
    let request = Request::from_json(json).unwrap();
    assert_eq!(request.command, Command::AutoSwitch { enabled: true });
    assert_eq!(request.to_json().unwrap(), json);

    let disabled = r#"{"version":2,"request_id":2,"command":{"auto-switch":{"enabled":false}}}"#;
    assert_eq!(
        Request::from_json(disabled).unwrap().command,
        Command::AutoSwitch { enabled: false }
    );
}

#[test]
fn unknown_command_is_rejected_by_deserialize() {
    let json =
        format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":1,"command":"future-command"}}"#);
    assert!(Request::from_json(&json).is_err());
    assert!(serde_json::from_str::<Request>(&json).is_err());
}

#[test]
fn unknown_command_is_a_dedicated_protocol_error() {
    let json =
        format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":1,"command":"future-command"}}"#);
    assert!(matches!(
        Request::from_json(&json),
        Err(ProtocolError::UnknownCommand)
    ));

    let nested = format!(
        r#"{{"version":{PROTOCOL_VERSION},"request_id":1,"command":{{"future-command":1}}}}"#
    );
    assert!(matches!(
        Request::from_json(&nested),
        Err(ProtocolError::UnknownCommand)
    ));
}

#[test]
fn malformed_json_is_rejected() {
    assert!(Request::from_json("{not-json").is_err());
}

#[test]
fn response_preserves_request_correlation() {
    let response = Response::success(99, serde_json::json!({"status":"ok"}));
    let decoded = Response::from_json(&response.to_json().unwrap()).unwrap();
    assert_eq!(decoded.clone().expect_for(99).unwrap().request_id, 99);
    assert!(matches!(
        decoded.expect_for(100),
        Err(ProtocolError::RequestIdMismatch { .. })
    ));
}

#[test]
fn response_rejects_version_mismatch() {
    let json = r#"{"version":99,"request_id":1,"result":{"Ok":{}}}"#;
    assert!(matches!(
        Response::from_json(json),
        Err(ProtocolError::VersionMismatch { .. })
    ));
}

#[test]
fn log_tail_line_count_is_bounded() {
    let json = format!(
        r#"{{"version":{PROTOCOL_VERSION},"request_id":1,"command":{{"log-tail":{{"lines":{}}}}}}}"#,
        MAX_LOG_TAIL_LINES + 1
    );
    assert!(matches!(
        Request::from_json(&json),
        Err(ProtocolError::LimitExceeded { .. })
    ));
}
