//! Behaviour of the production `ServiceApp` behind the IPC dispatch layer.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use adpi_ipc::{Command, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_model::{AuditCategory, AuditEvent};
use adpi_service::app::{dispatch, MaintenanceControl};
use adpi_service::ServiceApp;
use adpi_win::audit::{AuditLogger, PrivacyPolicy, RollingFileLog, DEFAULT_MAX_LOG_BYTES};
use adpi_win::doctor::{DoctorReport, DriverCheck, ServiceCheck};
use adpi_win::eventlog::MemoryEventLog;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("adpi-service-{name}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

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
fn doctor_returns_the_shared_report_shape_without_a_driver() {
    let app = ServiceApp::new(Some(r"\\.\pipe\AdaptiveDPI.test".to_owned()));
    app.service_start().expect("service starts");

    let doctor = dispatch(&app, &request(6, Command::Doctor)).result.unwrap();
    let report: DoctorReport = serde_json::from_value(doctor).expect("doctor report shape");

    assert_eq!(report.service, ServiceCheck::Running);
    assert_eq!(report.driver, DriverCheck::Unknown);
    assert!(!report.conflicts.checked);

    // Без каталога логов остаётся только in-memory буфер процесса.
    let tail = dispatch(&app, &request(7, Command::LogTail { lines: 5 }))
        .result
        .unwrap();
    assert_eq!(tail["source"], serde_json::json!("memory"));
    let lines = tail["lines"].as_array().expect("lines array");
    assert!(!lines.is_empty());
    assert!(lines[0].as_str().unwrap().starts_with("t="));
}

#[test]
fn log_tail_reads_the_same_rolling_log_as_the_audit_logger() {
    let dir = temp_dir("rolling");
    let mut logger = AuditLogger::new(
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
        PrivacyPolicy::redacted(),
    );
    logger
        .record(&AuditEvent::new(1_700_000_000_123, AuditCategory::Fault))
        .unwrap();

    let app = ServiceApp::new(None).with_log_dir(&dir);
    let tail = dispatch(&app, &request(8, Command::LogTail { lines: 5 }))
        .result
        .unwrap();

    assert_eq!(tail["source"], serde_json::json!("rolling_log"));
    let lines = tail["lines"].as_array().expect("lines array");
    assert_eq!(lines.len(), 1);
    assert!(lines[0]
        .as_str()
        .unwrap()
        .contains("\"category\":\"fault\""));

    let _ = std::fs::remove_dir_all(&dir);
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
