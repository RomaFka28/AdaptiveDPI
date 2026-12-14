//! Behaviour of the production `ServiceApp` behind the IPC dispatch layer.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adpi_ipc::{Command, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_model::{AuditCategory, AuditEvent};
use adpi_service::app::{dispatch, MaintenanceControl};
use adpi_service::ServiceApp;
use adpi_win::audit::{
    AuditLogger, PrivacyPolicy, RollingFileLog, DEFAULT_LOG_FILE, DEFAULT_MAX_LOG_BYTES,
    LOG_TAIL_MAX_BYTES,
};
use adpi_win::doctor::{DoctorReport, DoctorVerdict, DriverCheck, ServiceCheck};
use adpi_win::eventlog::MemoryEventLog;
use adpi_win::Metrics;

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
    assert!(!matches!(report.driver, DriverCheck::Ready { .. }));
    assert!(report.conflicts.checked);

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
fn log_tail_reports_a_written_decision_line() {
    let dir = temp_dir("rolling-decision");
    let mut logger = AuditLogger::new(
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
        PrivacyPolicy::redacted(),
    );
    logger
        .record(&AuditEvent::new(1_700_000_000_123, AuditCategory::Decision))
        .unwrap();

    let app = ServiceApp::new(None).with_log_dir(&dir);
    let tail = dispatch(&app, &request(9, Command::LogTail { lines: 5 }))
        .result
        .unwrap();

    assert_eq!(tail["source"], serde_json::json!("rolling_log"));
    let lines = tail["lines"].as_array().expect("lines array");
    assert_eq!(lines.len(), 1);
    assert!(lines[0]
        .as_str()
        .unwrap()
        .contains("\"category\":\"decision\""));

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

    assert_eq!(doctor["conflicts"]["checked"], serde_json::json!(true));
    assert!(
        !doctor["conflicts"].to_string().contains("Task"),
        "doctor must describe this build, not an external task: {}",
        doctor["conflicts"]
    );
}

#[test]
fn with_log_dir_keeps_lifecycle_records() {
    let dir = temp_dir("lifecycle");
    let app = ServiceApp::new(None).with_log_dir(&dir);
    app.service_start().expect("service starts");

    let tail = dispatch(&app, &request(10, Command::LogTail { lines: 10 }))
        .result
        .unwrap();

    assert_eq!(tail["source"], serde_json::json!("memory"));
    assert_eq!(tail["available"], serde_json::json!(1));
    let lines = tail["lines"].as_array().expect("lines array");
    assert!(
        lines
            .iter()
            .any(|line| line.as_str().unwrap().contains("service started")),
        "{lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn log_tail_merges_memory_and_rolling_lines() {
    let dir = temp_dir("merged");
    let mut logger = AuditLogger::new(
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
        PrivacyPolicy::redacted(),
    );
    logger
        .record(&AuditEvent::new(1_700_000_000_123, AuditCategory::Decision))
        .unwrap();

    let app = ServiceApp::new(None).with_log_dir(&dir);
    app.service_start().expect("service starts");
    let tail = dispatch(&app, &request(11, Command::LogTail { lines: 10 }))
        .result
        .unwrap();

    assert_eq!(tail["source"], serde_json::json!("memory+rolling_log"));
    assert_eq!(tail["available"], serde_json::json!(2));
    let lines = tail["lines"].as_array().expect("lines array");
    assert_eq!(lines.len(), 2);
    assert!(
        lines[0]
            .as_str()
            .unwrap()
            .contains("\"category\":\"decision\""),
        "{lines:?}"
    );
    assert!(
        lines[1].as_str().unwrap().contains("service started"),
        "{lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn log_tail_truncates_oversized_lines_to_the_byte_budget() {
    let dir = temp_dir("oversize");
    std::fs::write(
        dir.join(DEFAULT_LOG_FILE),
        "x".repeat(LOG_TAIL_MAX_BYTES * 2),
    )
    .unwrap();

    let app = ServiceApp::new(None).with_log_dir(&dir);
    let tail = dispatch(&app, &request(12, Command::LogTail { lines: 1 }))
        .result
        .unwrap();

    let lines = tail["lines"].as_array().expect("lines array");
    assert_eq!(lines.len(), 1);
    let text = lines[0].as_str().unwrap();
    assert!(text.len() <= LOG_TAIL_MAX_BYTES, "{} bytes", text.len());
    assert!(text.ends_with("[truncated]"), "{}", text);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_reports_paused_as_a_degraded_service_check() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");
    app.service_pause().expect("maintenance mode starts");

    let doctor = dispatch(&app, &request(13, Command::Doctor))
        .result
        .unwrap();
    let report: DoctorReport = serde_json::from_value(doctor).expect("doctor report shape");

    assert_eq!(report.service, ServiceCheck::Paused);
    assert!(matches!(
        report.verdict(),
        DoctorVerdict::Degraded | DoctorVerdict::Failed
    ));
}

#[test]
fn status_metrics_are_local_counters_and_default_to_zero() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let status = dispatch(&app, &request(14, Command::Status))
        .result
        .unwrap();
    let metrics = &status["metrics"];

    assert_eq!(metrics["scope"], serde_json::json!("local_counters"));
    assert_eq!(
        metrics["driver_composition"],
        serde_json::json!(false),
        "the service does not construct a Pipeline or WinDivert yet"
    );
    assert_eq!(status["windivert"], serde_json::json!("not_loaded"));
    let snapshot = &metrics["snapshot"];
    for field in [
        "success",
        "failure",
        "fail_open",
        "queue_drops",
        "strategy_switches",
    ] {
        assert_eq!(
            snapshot[field],
            serde_json::json!(0),
            "{field} defaults to zero"
        );
    }
    assert_eq!(snapshot["latency"]["samples"], serde_json::json!(0));
}

#[test]
fn a_retained_metrics_handle_is_visible_in_status() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let metrics = app.metrics();
    metrics.increment(adpi_win::metrics::SUCCESS_METRIC, 2);
    metrics.observe(
        adpi_win::metrics::LATENCY_METRIC,
        Duration::from_micros(1_500),
    );
    metrics.increment(adpi_win::metrics::QUEUE_DROP_METRIC, 1);

    let status = dispatch(&app, &request(15, Command::Status))
        .result
        .unwrap();
    let snapshot = &status["metrics"]["snapshot"];

    assert_eq!(snapshot["success"], serde_json::json!(2));
    assert_eq!(snapshot["queue_drops"], serde_json::json!(1));
    assert_eq!(snapshot["latency"]["samples"], serde_json::json!(1));
    assert_eq!(snapshot["latency"]["p50_micros"], serde_json::json!(1_500));
    assert_eq!(
        status["metrics"]["driver_composition"],
        serde_json::json!(false)
    );
}

#[test]
fn status_and_domains_never_claim_that_traffic_is_applied() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let status = dispatch(&app, &request(40, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["applied"], serde_json::json!(false));
    assert_eq!(status["pipeline"], serde_json::json!("not_attached"));
    assert_eq!(status["windivert"], serde_json::json!("not_loaded"));

    let added = dispatch(
        &app,
        &request(
            41,
            Command::Domains(DomainCommand::Add("example.com".to_owned())),
        ),
    )
    .result
    .expect("in-memory add is accepted");
    assert_eq!(added["applied"], serde_json::json!(false));
    assert_eq!(added["storage"], serde_json::json!("memory_only"));

    let tail = dispatch(&app, &request(42, Command::LogTail { lines: 5 }))
        .result
        .expect("log tail succeeds");
    assert!(
        tail.get("applied").is_none(),
        "log-tail reports records, not traffic application: {tail}"
    );
}

#[test]
fn status_reports_the_last_hosts_pin_pass() {
    let app = ServiceApp::new(None);
    let status = dispatch(&app, &request(900, Command::Status))
        .result
        .expect("status succeeds");
    assert!(
        status["dns_pin"].is_null(),
        "no pass has run, so the section is absent"
    );

    let config = adpi_config::DnsPinConfig {
        enabled: true,
        hosts: vec!["yt3.ggpht.com".to_owned()],
        refresh_seconds: 600,
        auto: false,
        static_hosts: std::collections::BTreeMap::new(),
        verify: true,
    };
    app.record_dns_pin_pass(
        &config,
        adpi_service::dns_pin::PinOutcome {
            checked: 1,
            pinned: 1,
            failed: 0,
            changed: true,
            cancelled: false,
        },
    );

    let status = dispatch(&app, &request(901, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["dns_pin"]["enabled"], serde_json::json!(true));
    assert_eq!(status["dns_pin"]["mode"], serde_json::json!("periodic"));
    assert_eq!(
        status["dns_pin"]["hosts"],
        serde_json::json!(["yt3.ggpht.com"])
    );
    assert_eq!(status["dns_pin"]["refresh_seconds"], serde_json::json!(600));
    assert_eq!(
        status["dns_pin"]["verify"],
        serde_json::json!(true),
        "certificate verification is on by default"
    );
    assert_eq!(
        status["dns_pin"]["auto"],
        serde_json::json!(false),
        "auto discovery is off by default"
    );
    assert_eq!(
        status["dns_pin"]["static_hosts"],
        serde_json::json!({}),
        "no explicit mappings were configured"
    );
    assert_eq!(status["dns_pin"]["last"]["checked"], serde_json::json!(1));
    assert_eq!(status["dns_pin"]["last"]["pinned"], serde_json::json!(1));
    assert_eq!(status["dns_pin"]["last"]["failed"], serde_json::json!(0));
    assert_eq!(
        status["dns_pin"]["last"]["changed"],
        serde_json::json!(true)
    );
    let at_unix = status["dns_pin"]["last"]["at_unix"]
        .as_u64()
        .expect("the pass carries a timestamp");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs();
    assert!(
        now.saturating_sub(at_unix) < 300,
        "the timestamp is the pass time, not a constant: {status}"
    );

    // A cancelled pass must not replace the recorded result.
    app.record_dns_pin_pass(
        &config,
        adpi_service::dns_pin::PinOutcome {
            checked: 0,
            pinned: 0,
            failed: 0,
            changed: false,
            cancelled: true,
        },
    );
    let status = dispatch(&app, &request(9011, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["dns_pin"]["last"]["pinned"], serde_json::json!(1));

    // A one-shot section reports its own mode, and a later pass replaces the
    // last result instead of accumulating it.
    let one_shot = adpi_config::DnsPinConfig {
        enabled: true,
        hosts: vec!["yt3.ggpht.com".to_owned()],
        refresh_seconds: 0,
        auto: false,
        static_hosts: std::collections::BTreeMap::new(),
        verify: true,
    };
    app.record_dns_pin_pass(
        &one_shot,
        adpi_service::dns_pin::PinOutcome {
            checked: 2,
            pinned: 0,
            failed: 1,
            changed: false,
            cancelled: false,
        },
    );
    let status = dispatch(&app, &request(902, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["dns_pin"]["mode"], serde_json::json!("one_shot"));
    assert_eq!(status["dns_pin"]["last"]["checked"], serde_json::json!(2));
    assert_eq!(status["dns_pin"]["last"]["failed"], serde_json::json!(1));
    assert_eq!(
        status["dns_pin"]["last"]["pinned"],
        serde_json::json!(0),
        "a failed lookup pins nothing"
    );
    assert_eq!(
        status["dns_pin"]["last"]["changed"],
        serde_json::json!(false),
        "a failed pass does not rewrite the block"
    );

    // A disabled section still runs one clearing pass; it must not claim
    // interval mode.
    // The startup snapshot may carry a host list and an interval in a
    // disabled section; neither is used while the section is off.
    let disabled = adpi_config::DnsPinConfig {
        enabled: false,
        hosts: vec!["yt3.ggpht.com".to_owned()],
        refresh_seconds: 600,
        auto: false,
        static_hosts: std::collections::BTreeMap::new(),
        verify: true,
    };
    app.record_dns_pin_pass(
        &disabled,
        adpi_service::dns_pin::PinOutcome {
            checked: 0,
            pinned: 0,
            failed: 0,
            changed: true,
            cancelled: false,
        },
    );
    let status = dispatch(&app, &request(903, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["dns_pin"]["mode"], serde_json::json!("disabled"));
    assert_eq!(status["dns_pin"]["last"]["checked"], serde_json::json!(0));
    assert_eq!(
        status["dns_pin"]["hosts"],
        serde_json::json!(["yt3.ggpht.com"]),
        "a disabled section still reports the names it carries"
    );
    assert_eq!(status["dns_pin"]["refresh_seconds"], serde_json::json!(600));
}
