//! Политика прав IPC: read-only владелец не может менять состояние.

use adpi_ipc::{Command, ConfigCommand, DomainCommand, Request, Response, PROTOCOL_VERSION};
use adpi_service::app::{
    command_requires_admin, dispatch, dispatch_for, dispatch_payload_for, Authority,
};
use adpi_service::FakeApp;

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

fn mutating() -> Vec<Command> {
    vec![
        Command::Config(ConfigCommand::Apply("C:\\cfg".to_owned())),
        Command::Config(ConfigCommand::ApplyChecked {
            path: "C:\\cfg".to_owned(),
            expected_version: 1,
        }),
        Command::Config(ConfigCommand::ApplyInCalibration {
            path: "C:\\cfg".to_owned(),
            expected_version: 1,
            session: "sess-1".to_owned(),
        }),
        Command::Config(ConfigCommand::Preview("C:\\cfg".to_owned())),
        Command::Domains(DomainCommand::Add("example.com".to_owned())),
        Command::Domains(DomainCommand::Remove("example.com".to_owned())),
        Command::Pause,
        Command::Resume,
        Command::AutoSwitch { enabled: true },
        Command::SetTestOverride {
            domain: "youtube.com".to_owned(),
            strategy: "tls_split".to_owned(),
            ttl_secs: 10,
        },
        Command::ClearTestOverride,
        Command::SetLeasedTestOverride {
            domain: "youtube.com".to_owned(),
            strategy: "tls_split".to_owned(),
            ttl_secs: 10,
        },
        Command::ClearLeasedTestOverride {
            lease: "lease-1".to_owned(),
        },
        Command::BeginCalibration,
        Command::CheckCalibration {
            session: "sess-1".to_owned(),
        },
        Command::EndCalibration {
            session: "sess-1".to_owned(),
        },
        Command::SetSessionTestOverride {
            session: "sess-1".to_owned(),
            domain: "youtube.com".to_owned(),
            strategy: "tls_split".to_owned(),
            ttl_secs: 10,
        },
        Command::Shutdown,
    ]
}

fn read_only() -> Vec<Command> {
    vec![
        Command::Status,
        Command::Doctor,
        Command::Config(ConfigCommand::Validate),
        Command::Domains(DomainCommand::List),
        Command::Domains(DomainCommand::ListSelection {
            offset: 0,
            limit: 7,
        }),
        Command::Probe("example.com".to_owned()),
        Command::LogTail { lines: 10 },
    ]
}

#[test]
fn mutating_commands_require_administrator_authority() {
    for command in mutating() {
        assert!(
            command_requires_admin(&command),
            "{command:?} must require admin"
        );
    }
    for command in read_only() {
        assert!(
            !command_requires_admin(&command),
            "{command:?} must stay read-only"
        );
    }
}

#[test]
fn read_only_owner_can_use_read_commands() {
    let app = FakeApp::new();
    for (index, command) in read_only().into_iter().enumerate() {
        let response = dispatch_for(&app, &request(index as u64, command), Authority::ReadOnly);
        assert!(response.result.is_ok(), "read-only command failed");
    }
    assert_eq!(app.calls().len(), read_only().len());
}

#[test]
fn read_only_owner_cannot_mutate_and_app_is_not_called() {
    let app = FakeApp::new();
    for (index, command) in mutating().into_iter().enumerate() {
        let response = dispatch_for(
            &app,
            &request(100 + index as u64, command),
            Authority::ReadOnly,
        );
        assert_eq!(response.request_id, 100 + index as u64);
        let error = response.result.expect_err("mutation is denied");
        assert_eq!(error.code, "access_denied");
    }
    assert!(
        app.calls().is_empty(),
        "a denied command must not reach the App"
    );
}

#[test]
fn administrator_can_mutate_and_local_dispatch_keeps_full_rights() {
    let app = FakeApp::new();
    let response = dispatch_for(&app, &request(1, Command::Pause), Authority::Administrator);
    assert!(response.result.is_ok());

    let local = dispatch(&app, &request(2, Command::Shutdown));
    assert!(local.result.is_ok());
    assert_eq!(app.calls(), vec!["pause".to_owned(), "shutdown".to_owned()]);
}

#[test]
fn payload_path_applies_the_same_policy() {
    let app = FakeApp::new();
    let payload = format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":55,"command":"pause"}}"#);

    let denied = dispatch_payload_for(&app, payload.as_bytes(), Authority::ReadOnly);
    let response = Response::from_json(std::str::from_utf8(&denied).unwrap()).unwrap();
    assert_eq!(response.request_id, 55);
    assert_eq!(response.result.unwrap_err().code, "access_denied");
    assert!(app.calls().is_empty());

    let allowed = dispatch_payload_for(&app, payload.as_bytes(), Authority::Administrator);
    assert!(Response::from_json(std::str::from_utf8(&allowed).unwrap())
        .unwrap()
        .result
        .is_ok());
}
#[cfg(windows)]
mod identity_policy {
    use adpi_ipc::{Command, ConfigCommand, DomainCommand, Request, PROTOCOL_VERSION};
    use adpi_service::app::{dispatch_for, Authority};
    use adpi_service::FakeApp;
    use adpi_win::ipc_server::ClientIdentity;

    const OWNER: &str = "S-1-5-21-1111-2222-3333-1001";
    const ADMIN: &str = "S-1-5-21-1111-2222-3333-1002";

    fn identity(sid: &str, is_owner: bool, is_admin: bool) -> ClientIdentity {
        ClientIdentity {
            sid: sid.to_owned(),
            is_owner,
            is_admin,
        }
    }

    fn authority(identity: &ClientIdentity) -> Authority {
        Authority::from_identity(identity.is_owner, identity.is_admin)
    }

    fn request(id: u64, command: Command) -> Request {
        Request {
            version: PROTOCOL_VERSION,
            request_id: id,
            command,
        }
    }

    fn mutating() -> Vec<Command> {
        vec![
            Command::Config(ConfigCommand::Apply("C:\\cfg".to_owned())),
            Command::Domains(DomainCommand::Add("example.com".to_owned())),
            Command::Domains(DomainCommand::Remove("example.com".to_owned())),
            Command::Pause,
            Command::Resume,
            Command::AutoSwitch { enabled: false },
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "direct".to_owned(),
                ttl_secs: 5,
            },
            Command::ClearTestOverride,
            Command::Shutdown,
        ]
    }

    #[test]
    fn owner_membership_never_grants_mutation() {
        let owner = identity(OWNER, true, false);
        assert!(!authority(&owner).can_mutate());
        assert_eq!(authority(&owner), Authority::ReadOnly);
    }

    #[test]
    fn mutation_results_follow_administrator_membership_only() {
        let cases = [
            (identity(OWNER, true, false), false),
            (identity(OWNER, true, true), true),
            (identity(ADMIN, false, true), true),
        ];

        for (identity, allowed) in cases {
            let app = FakeApp::new();
            for (index, command) in mutating().into_iter().enumerate() {
                let response = dispatch_for(
                    &app,
                    &request(index as u64, command.clone()),
                    authority(&identity),
                );
                if allowed {
                    assert!(
                        response.result.is_ok(),
                        "{command:?} must be accepted for admin identity {identity:?}"
                    );
                } else {
                    let error = response
                        .result
                        .expect_err("non-admin identity must be denied");
                    assert_eq!(error.code, "access_denied", "{command:?}");
                }
            }
            if allowed {
                assert_eq!(app.calls().len(), mutating().len());
            } else {
                assert!(
                    app.calls().is_empty(),
                    "a denied command must not reach the App"
                );
            }
        }
    }

    #[test]
    fn read_commands_stay_available_to_the_non_admin_owner() {
        let identity = identity(OWNER, true, false);
        let app = FakeApp::new();
        let read_only = [
            Command::Status,
            Command::Doctor,
            Command::Config(ConfigCommand::Validate),
            Command::Domains(DomainCommand::List),
            Command::Probe("example.com".to_owned()),
            Command::LogTail { lines: 10 },
        ];

        for (index, command) in read_only.into_iter().enumerate() {
            let response = dispatch_for(
                &app,
                &request(index as u64, command.clone()),
                authority(&identity),
            );
            assert!(response.result.is_ok(), "{command:?} must stay read-only");
        }
    }
}
