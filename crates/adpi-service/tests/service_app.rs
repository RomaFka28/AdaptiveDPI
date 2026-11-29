//! Behaviour of the production `ServiceApp` behind the IPC dispatch layer.

use std::sync::{Arc, Mutex};

use adpi_ipc::{Command, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_service::app::{dispatch, MaintenanceControl};
use adpi_service::ServiceApp;

#[derive(Default)]
struct RecordingMaintenance {
    calls: Mutex<Vec<String>>,
}

impl RecordingMaintenance {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls lock").clone()
    }
}

impl MaintenanceControl for RecordingMaintenance {
    fn pause(&self) -> Result<(), String> {
        self.calls
            .lock()
            .expect("calls lock")
            .push("pause".to_owned());
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        self.calls
            .lock()
            .expect("calls lock")
            .push("resume".to_owned());
        Ok(())
    }
}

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

#[test]
fn ipc_pause_and_resume_are_routed_through_the_attached_control() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");
    let control = Arc::new(RecordingMaintenance::default());
    app.attach_maintenance(control.clone());

    assert!(dispatch(&app, &request(8, Command::Pause)).result.is_ok());
    assert!(dispatch(&app, &request(9, Command::Resume)).result.is_ok());

    assert_eq!(
        control.calls(),
        vec!["pause".to_owned(), "resume".to_owned()]
    );
}

#[test]
fn wildcard_domains_use_the_config_canonical_form() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let added = dispatch(
        &app,
        &request(
            10,
            Command::Domains(DomainCommand::Add("*.Example.COM.".to_owned())),
        ),
    );
    let value = added.result.expect("wildcard is accepted");
    assert_eq!(value["domains"], serde_json::json!(["*.example.com"]));
    assert_eq!(value["count"], serde_json::json!(1));

    let removed = dispatch(
        &app,
        &request(
            11,
            Command::Domains(DomainCommand::Remove("*.example.com".to_owned())),
        ),
    );
    assert_eq!(removed.result.unwrap()["count"], serde_json::json!(0));
}

#[test]
fn wildcard_domains_outside_the_canonical_form_are_rejected() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    for (id, pattern) in [
        (20, "*example.com"),
        (21, "*."),
        (22, "a.*.example.com"),
        (23, "**.example.com"),
    ] {
        let response = dispatch(
            &app,
            &request(id, Command::Domains(DomainCommand::Add(pattern.to_owned()))),
        );
        assert_eq!(
            response.result.expect_err("invalid wildcard").code,
            "invalid_domain",
            "{pattern} must be rejected",
        );
    }
}

#[test]
fn domain_mutations_are_explicitly_in_memory_only() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let added = dispatch(
        &app,
        &request(
            30,
            Command::Domains(DomainCommand::Add("Example.COM.".to_owned())),
        ),
    )
    .result
    .expect("in-memory add is accepted");
    assert_eq!(added["storage"], serde_json::json!("memory_only"));
    assert_eq!(added["applied"], serde_json::json!(false));
    assert!(
        added["reason"]
            .as_str()
            .expect("reason")
            .contains("pipeline"),
        "the response must explain why the change is not applied: {added}"
    );

    let removed = dispatch(
        &app,
        &request(
            31,
            Command::Domains(DomainCommand::Remove("example.com".to_owned())),
        ),
    )
    .result
    .expect("in-memory remove is accepted");
    assert_eq!(removed["applied"], serde_json::json!(false));

    let listed = dispatch(&app, &request(32, Command::Domains(DomainCommand::List)))
        .result
        .expect("list is accepted");
    assert_eq!(listed["storage"], serde_json::json!("memory_only"));
}

#[test]
fn pause_and_resume_report_the_real_maintenance_scope() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let paused = dispatch(&app, &request(33, Command::Pause))
        .result
        .expect("local pause is accepted");
    assert_eq!(
        paused["maintenance_scope"],
        serde_json::json!("local_state_only")
    );
    assert_eq!(paused["paused"], serde_json::json!(true));

    app.attach_maintenance(Arc::new(RecordingMaintenance::default()));
    let resumed = dispatch(&app, &request(34, Command::Resume))
        .result
        .expect("SCM pause is accepted");
    assert_eq!(resumed["maintenance_scope"], serde_json::json!("scm"));
}

#[test]
fn pipeline_commands_fail_instead_of_reporting_false_success() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let probe = dispatch(&app, &request(35, Command::Probe("example.com".to_owned())))
        .result
        .expect_err("probe needs the packet pipeline");
    assert_eq!(probe.code, "probe_unavailable");

    let apply = dispatch(
        &app,
        &request(
            36,
            Command::Config(adpi_ipc::ConfigCommand::Apply("C:\\cfg".to_owned())),
        ),
    )
    .result
    .expect_err("config apply needs the pipeline");
    assert_eq!(apply.code, "config_apply_unavailable");
}

#[test]
fn doctor_does_not_defer_work_to_another_task() {
    let app = ServiceApp::new(None);
    let doctor = dispatch(&app, &request(37, Command::Doctor))
        .result
        .expect("doctor succeeds");

    assert_eq!(doctor["conflicts"]["checked"], serde_json::json!(false));
    assert!(
        !doctor["conflicts"].to_string().contains("Task"),
        "doctor must describe this build, not an external task: {}",
        doctor["conflicts"]
    );
}
