//! Behaviour of the production `ServiceApp` behind the IPC dispatch layer.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adpi_config::{FileConfigStore, SystemClock};
use adpi_core::selection::SelectionRuntime;
use adpi_ipc::{Command, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_model::{AuditCategory, AuditEvent, Decision, DomainName, StrategyId};
use adpi_service::app::{dispatch, MaintenanceControl};
use adpi_service::{DataPathOwner, DataPathStatus, ServiceApp};
use adpi_win::audit::{
    AuditLogger, PrivacyPolicy, RollingFileLog, DEFAULT_LOG_FILE, DEFAULT_MAX_LOG_BYTES,
    LOG_TAIL_MAX_BYTES,
};
use adpi_win::doctor::{DoctorReport, DoctorVerdict, DriverCheck, ServiceCheck};
use adpi_win::eventlog::MemoryEventLog;
use adpi_win::{CloseOutcome, Metrics, PolicySnapshot, RuleCounts};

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
    // The test probes the host independently. A real successful scan must still
    // be reflected in the service report when the host permits it.
    assert_eq!(
        report.conflicts.checked,
        adpi_win::doctor::probe_conflicts().checked
    );
    if !report.conflicts.checked {
        assert_eq!(
            report.conflicts,
            adpi_win::doctor::ConflictReport::default()
        );
    }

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

    let conflicts: adpi_win::doctor::ConflictReport =
        serde_json::from_value(doctor["conflicts"].clone()).expect("conflict report");
    assert_eq!(
        conflicts.checked,
        adpi_win::doctor::probe_conflicts().checked
    );
    if !conflicts.checked {
        assert_eq!(conflicts, adpi_win::doctor::ConflictReport::default());
    }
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

const TEST_SERVICE_CONFIG: &str = "version = 1\n";

const MIXED_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true

[[strategies]]
id = "http_host_split"
enabled = false
risk = "low"
cost = 15

[strategies.parameters]
split_offset = 1
"#;

const INITIAL_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

struct TestConfigDir(PathBuf);

impl TestConfigDir {
    fn new(name: &str) -> Self {
        Self(temp_dir(name))
    }

    fn write_sources(&self, name: &str, domains: &str, strategies: &str) -> PathBuf {
        let directory = self.0.join(name);
        std::fs::create_dir_all(&directory).expect("create config source directory");
        std::fs::write(directory.join("service.toml"), TEST_SERVICE_CONFIG)
            .expect("write service config");
        std::fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        std::fs::write(directory.join("strategies.toml"), strategies)
            .expect("write strategies config");
        directory
    }

    fn open_store(&self, name: &str, domains: &str, strategies: &str) -> Arc<FileConfigStore> {
        let directory = self.write_sources(name, domains, strategies);
        Arc::new(
            FileConfigStore::open(directory, Arc::new(SystemClock::new()))
                .expect("open config store"),
        )
    }
}

impl Drop for TestConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplaceAckMode {
    Immediate,
    PendingIdleAck,
}

struct TestDataPathStatus {
    open: AtomicBool,
    paused: AtomicBool,
    outcome: Mutex<Option<CloseOutcome>>,
    published_version: Mutex<Option<u64>>,
    snapshot: Mutex<PolicySnapshot>,
    enabled_strategies: Mutex<Vec<String>>,
    selection: Arc<SelectionRuntime>,
    fail_next_replace: Mutex<Option<String>>,
    #[cfg(windows)]
    ack_mode: Mutex<ReplaceAckMode>,
    replace_calls: AtomicUsize,
}

impl TestDataPathStatus {
    fn new(enabled_strategies: Vec<String>) -> Self {
        Self {
            open: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            outcome: Mutex::new(None),
            published_version: Mutex::new(None),
            snapshot: Mutex::new(PolicySnapshot {
                version: None,
                skipped_rules: Vec::new(),
                rule_counts: RuleCounts::default(),
            }),
            enabled_strategies: Mutex::new(enabled_strategies),
            selection: Arc::new(SelectionRuntime::new()),
            fail_next_replace: Mutex::new(None),
            #[cfg(windows)]
            ack_mode: Mutex::new(ReplaceAckMode::Immediate),
            replace_calls: AtomicUsize::new(0),
        }
    }

    fn selection(&self) -> Arc<SelectionRuntime> {
        Arc::clone(&self.selection)
    }

    #[cfg(windows)]
    fn fail_next_replace(&self, message: impl Into<String>) {
        *self.fail_next_replace.lock().expect("fail lock") = Some(message.into());
    }

    #[cfg(windows)]
    fn publish_without_ack(&self) {
        *self.ack_mode.lock().expect("ack mode lock") = ReplaceAckMode::PendingIdleAck;
    }

    #[cfg(windows)]
    fn replace_calls(&self) -> usize {
        self.replace_calls.load(Ordering::SeqCst)
    }
}

impl DataPathStatus for TestDataPathStatus {
    fn is_failed(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        *self.outcome.lock().expect("outcome lock")
    }

    fn pause(&self) -> Result<(), String> {
        if !self.is_open() {
            return Err("the data path is stopped".to_owned());
        }
        self.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        if !self.is_open() {
            return Err("the data path is stopped".to_owned());
        }
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        if !self.open.swap(false, Ordering::SeqCst) {
            return CloseOutcome::AlreadyClosed;
        }
        *self.outcome.lock().expect("outcome lock") = Some(CloseOutcome::Closed);
        CloseOutcome::Closed
    }

    fn policy_snapshot(&self) -> PolicySnapshot {
        self.snapshot.lock().expect("snapshot lock").clone()
    }

    fn published_policy_version(&self) -> Option<u64> {
        *self
            .published_version
            .lock()
            .expect("published version lock")
    }

    fn set_policy_snapshot_version(&self, version: Option<u64>) {
        *self
            .published_version
            .lock()
            .expect("published version lock") = version;
        self.snapshot.lock().expect("snapshot lock").version = version;
    }

    #[cfg(windows)]
    fn replace_policy(
        &self,
        policy: adpi_win::RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), String> {
        self.replace_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(message) = self.fail_next_replace.lock().expect("fail lock").take() {
            return Err(message);
        }
        let mut published = self
            .published_version
            .lock()
            .expect("published version lock");
        if let Some(current) = *published {
            match version {
                Some(requested) if requested > current => {}
                _ => {
                    return Err(
                        "the policy snapshot is stale; a newer version is already desired"
                            .to_owned(),
                    );
                }
            }
        }
        *published = version;
        drop(published);

        if *self.ack_mode.lock().expect("ack mode lock") == ReplaceAckMode::PendingIdleAck {
            return Ok(());
        }

        let mut snapshot = self.snapshot.lock().expect("snapshot lock");
        snapshot.version = version;
        snapshot.skipped_rules = policy.skipped_rules;
        *self
            .enabled_strategies
            .lock()
            .expect("enabled strategies lock") = policy
            .pipeline
            .strategies
            .iter()
            .map(|strategy| strategy.id.as_str().to_owned())
            .collect();
        Ok(())
    }

    fn set_test_override(&self, domain: &str, strategy: &str, ttl: Duration) -> Result<(), String> {
        let parsed_domain = DomainName::parse(domain).map_err(|error| error.to_string())?;
        let resolved_strategy = if strategy == "direct" {
            None
        } else {
            let enabled = self
                .enabled_strategies
                .lock()
                .expect("enabled strategies lock");
            if !enabled.iter().any(|id| id == strategy) {
                return Err(format!(
                    "strategy '{strategy}' is not enabled in the active runtime policy"
                ));
            }
            Some(StrategyId::new(strategy))
        };
        self.selection
            .set_test_override(parsed_domain, resolved_strategy, ttl);
        Ok(())
    }

    fn clear_test_override(&self) {
        self.selection.clear_test_override();
    }

    fn enabled_strategies(&self) -> Vec<String> {
        self.enabled_strategies
            .lock()
            .expect("enabled strategies lock")
            .clone()
    }
}

struct TestDataPathOwner {
    status: Arc<TestDataPathStatus>,
}

impl DataPathOwner for TestDataPathOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        self.status.clone()
    }

    fn stop(&mut self) {
        self.status.close();
    }
}

fn attach_test_data_path(
    app: &ServiceApp,
    enabled_strategies: Vec<String>,
) -> Arc<TestDataPathStatus> {
    let status = Arc::new(TestDataPathStatus::new(enabled_strategies));
    app.attach_owned_data_path(Box::new(TestDataPathOwner {
        status: Arc::clone(&status),
    }))
    .expect("attach test data path");
    status
}

#[test]
fn status_reports_enabled_strategies_and_excludes_disabled() {
    let bare = ServiceApp::new(None);
    let bare_status = dispatch(&bare, &request(910, Command::Status))
        .result
        .expect("bare status succeeds");
    assert_eq!(bare_status["enabled_strategies"], serde_json::json!([]));

    let dir = TestConfigDir::new("enabled-strategies");
    let store = dir.open_store("active", INITIAL_DOMAINS_CONFIG, MIXED_STRATEGIES_CONFIG);
    let configured = ServiceApp::new(None).with_config_store(store);
    let configured_status = dispatch(&configured, &request(911, Command::Status))
        .result
        .expect("configured status succeeds");
    assert_eq!(
        configured_status["enabled_strategies"],
        serde_json::json!(["tls_split", "tls_multidisorder"]),
        "status must report enabled strategies from config store and exclude disabled ones"
    );

    attach_test_data_path(&configured, vec!["tls_split".to_owned()]);
    let attached_status = dispatch(&configured, &request(912, Command::Status))
        .result
        .expect("attached status succeeds");
    assert_eq!(
        attached_status["enabled_strategies"],
        serde_json::json!(["tls_split"]),
        "status must prefer active policy strategies from the attached data path"
    );
}

#[test]
fn set_and_clear_test_override_dispatch_validates_state_and_strategy() {
    let unattached = ServiceApp::new(None);
    unattached.service_start().expect("service starts");
    let unavailable = dispatch(
        &unattached,
        &request(
            920,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "direct".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("unattached data path rejects test override");
    assert_eq!(unavailable.code, "test_override_unavailable");

    let app = ServiceApp::new(None);
    let status = attach_test_data_path(&app, vec!["tls_split".to_owned()]);
    app.service_start().expect("service starts");
    let selection = status.selection();
    let domain = DomainName::parse("youtube.com").expect("valid domain");

    let direct_response = dispatch(
        &app,
        &request(
            921,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "direct".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect("direct test override is accepted");
    assert_eq!(direct_response["domain"], serde_json::json!("youtube.com"));
    assert_eq!(direct_response["strategy"], serde_json::json!("direct"));
    assert_eq!(direct_response["ttl_secs"], serde_json::json!(5));
    assert_eq!(direct_response["active"], serde_json::json!(true));
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Direct)
    );

    let strategy_response = dispatch(
        &app,
        &request(
            922,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 10,
            },
        ),
    )
    .result
    .expect("enabled strategy test override is accepted");
    assert_eq!(
        strategy_response["strategy"],
        serde_json::json!("tls_split")
    );
    assert_eq!(strategy_response["active"], serde_json::json!(true));
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Apply(StrategyId::new("tls_split")))
    );

    let disabled_err = dispatch(
        &app,
        &request(
            923,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_multidisorder".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("disabled strategy is rejected");
    assert_eq!(disabled_err.code, "test_override_failed");

    let unknown_err = dispatch(
        &app,
        &request(
            924,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "nonexistent_strategy".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("nonexistent strategy is rejected");
    assert_eq!(unknown_err.code, "test_override_failed");

    let cleared = dispatch(&app, &request(925, Command::ClearTestOverride))
        .result
        .expect("clear test override succeeds");
    assert_eq!(cleared["cleared"], serde_json::json!(true));
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        None
    );

    dispatch(&app, &request(926, Command::Pause))
        .result
        .expect("pause succeeds");
    let paused_direct = dispatch(
        &app,
        &request(
            927,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "direct".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("paused service rejects direct test override");
    assert_eq!(paused_direct.code, "service_paused");

    let paused_strategy = dispatch(
        &app,
        &request(
            928,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("paused service rejects strategy test override");
    assert_eq!(paused_strategy.code, "service_paused");

    dispatch(&app, &request(929, Command::Resume))
        .result
        .expect("resume succeeds");
    dispatch(
        &app,
        &request(
            930,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect("test override works again after resume");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Apply(StrategyId::new("tls_split")))
    );

    app.service_stop().expect("service stops");
}

#[test]
fn pause_automatically_clears_active_test_override() {
    let app = ServiceApp::new(None);
    let status = attach_test_data_path(&app, vec!["tls_split".to_owned()]);
    app.service_start().expect("service starts");
    let selection = status.selection();
    let domain = DomainName::parse("youtube.com").expect("valid domain");

    dispatch(
        &app,
        &request(
            940,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 10,
            },
        ),
    )
    .result
    .expect("test override set before IPC pause");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Apply(StrategyId::new("tls_split")))
    );

    dispatch(&app, &request(941, Command::Pause))
        .result
        .expect("IPC pause succeeds");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        None,
        "Command::Pause must clear the active test override"
    );

    dispatch(&app, &request(942, Command::Resume))
        .result
        .expect("IPC resume succeeds");
    dispatch(
        &app,
        &request(
            943,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "direct".to_owned(),
                ttl_secs: 10,
            },
        ),
    )
    .result
    .expect("test override set before service_pause");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Direct)
    );

    app.service_pause().expect("SCM pause succeeds");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        None,
        "service_pause / pause_data_path must clear the active test override"
    );

    app.service_stop().expect("service stops");
}

#[cfg(windows)]
#[test]
fn config_apply_automatically_clears_active_test_override_and_updates_enabled_strategies() {
    use adpi_ipc::ConfigCommand;

    const INITIAL_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder"]
"#;

    let dir = TestConfigDir::new("config-apply-override");
    let store = dir.open_store("active", INITIAL_DOMAINS_CONFIG, INITIAL_STRATEGIES_CONFIG);
    let app = ServiceApp::new(None).with_config_store(store);
    let status = attach_test_data_path(&app, vec!["tls_split".to_owned()]);
    app.service_start().expect("service starts");
    let selection = status.selection();
    let domain = DomainName::parse("youtube.com").expect("valid domain");

    dispatch(
        &app,
        &request(
            950,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 10,
            },
        ),
    )
    .result
    .expect("test override set before config apply");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Apply(StrategyId::new("tls_split")))
    );

    let candidate_dir = dir.write_sources(
        "candidate",
        CANDIDATE_DOMAINS_CONFIG,
        CANDIDATE_STRATEGIES_CONFIG,
    );
    let apply_response = dispatch(
        &app,
        &request(
            951,
            Command::Config(ConfigCommand::Apply(
                candidate_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("config apply succeeds");
    assert_eq!(apply_response["applied"], serde_json::json!(true));
    assert_eq!(apply_response["snapshot_version"], serde_json::json!(2));
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        None,
        "ConfigCommand::Apply must clear the active test override"
    );

    let updated_status = dispatch(&app, &request(952, Command::Status))
        .result
        .expect("status after config apply succeeds");
    assert_eq!(
        updated_status["enabled_strategies"],
        serde_json::json!(["tls_multidisorder"]),
        "status must reflect the new active policy enabled strategies"
    );

    let old_strategy_err = dispatch(
        &app,
        &request(
            953,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_split".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect_err("newly disabled strategy must be rejected");
    assert_eq!(old_strategy_err.code, "test_override_failed");

    dispatch(
        &app,
        &request(
            954,
            Command::SetTestOverride {
                domain: "youtube.com".to_owned(),
                strategy: "tls_multidisorder".to_owned(),
                ttl_secs: 5,
            },
        ),
    )
    .result
    .expect("newly enabled strategy must be accepted");
    assert_eq!(
        selection.active_override_for(&domain, Duration::from_secs(1)),
        Some(Decision::Apply(StrategyId::new("tls_multidisorder")))
    );

    app.service_stop().expect("service stops");
}

#[cfg(windows)]
#[test]
fn config_apply_retries_replace_policy_when_pipeline_lags_after_policy_apply_failed() {
    use adpi_ipc::ConfigCommand;

    const INITIAL_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder"]
"#;

    let dir = TestConfigDir::new("config-apply-retry-lagging-pipeline");
    let store = dir.open_store("active", INITIAL_DOMAINS_CONFIG, INITIAL_STRATEGIES_CONFIG);
    let app = ServiceApp::new(None).with_config_store(store);
    let status = attach_test_data_path(&app, vec!["tls_split".to_owned()]);
    assert!(app.record_policy_snapshot_version(Some(1)));
    app.service_start().expect("service starts");

    let candidate_dir = dir.write_sources(
        "candidate",
        CANDIDATE_DOMAINS_CONFIG,
        CANDIDATE_STRATEGIES_CONFIG,
    );
    let candidate_arg = candidate_dir.to_string_lossy().into_owned();

    status.fail_next_replace("simulated packet thread swap failure");
    let first_err = dispatch(
        &app,
        &request(
            960,
            Command::Config(ConfigCommand::Apply(candidate_arg.clone())),
        ),
    )
    .result
    .expect_err("first apply must fail with policy_apply_failed");
    assert_eq!(first_err.code, "policy_apply_failed");
    assert_eq!(status.replace_calls(), 1);
    assert_eq!(status.policy_snapshot().version, Some(1));
    let failed = dispatch(&app, &request(964, Command::Status))
        .result
        .expect("status");
    assert_eq!(failed["config"]["state"], serde_json::json!("failed"));
    assert_eq!(failed["config"]["persisted_version"], serde_json::json!(2));
    assert_eq!(failed["config"]["active_version"], serde_json::json!(1));
    let conflict = dispatch(
        &app,
        &request(
            965,
            Command::Config(ConfigCommand::ApplyChecked {
                path: candidate_arg.clone(),
                expected_version: 1,
            }),
        ),
    )
    .result
    .expect_err("stale generation must be rejected");
    assert_eq!(conflict.code, "config_generation_conflict");
    assert_eq!(status.replace_calls(), 1);
    let preview = dispatch(
        &app,
        &request(
            966,
            Command::Config(ConfigCommand::Preview(candidate_arg.clone())),
        ),
    )
    .result
    .expect("preview succeeds");
    assert_eq!(preview["expected_version"], serde_json::json!(2));
    assert_eq!(preview["changed"], serde_json::json!(false));

    let second_ok = dispatch(
        &app,
        &request(
            961,
            Command::Config(ConfigCommand::Apply(candidate_arg.clone())),
        ),
    )
    .result
    .expect("retry with identical config must recover lagging pipeline");
    assert_eq!(second_ok["applied"], serde_json::json!(true));
    assert_eq!(second_ok["old_version"], serde_json::json!(2));
    assert_eq!(second_ok["new_version"], serde_json::json!(2));
    assert_eq!(second_ok["snapshot_version"], serde_json::json!(2));
    assert_eq!(status.replace_calls(), 2);
    assert_eq!(status.policy_snapshot().version, Some(2));

    let updated_status = dispatch(&app, &request(962, Command::Status))
        .result
        .expect("status after recovery succeeds");
    assert_eq!(
        updated_status["enabled_strategies"],
        serde_json::json!(["tls_multidisorder"])
    );
    assert_eq!(updated_status["pipeline_version"], serde_json::json!(2));
    assert_eq!(updated_status["applied"], serde_json::json!(true));

    // A subsequent identical apply is now a true no-op because the live pipeline matches version 2.
    let third_ok = dispatch(
        &app,
        &request(963, Command::Config(ConfigCommand::Apply(candidate_arg))),
    )
    .result
    .expect("third apply remains a no-op once pipeline caught up");
    assert_eq!(third_ok["applied"], serde_json::json!(true));
    assert_eq!(status.replace_calls(), 2);

    app.service_stop().expect("service stops");
}

#[cfg(windows)]
#[test]
fn config_apply_repeat_while_pending_idle_ack_is_idempotent_no_op() {
    use adpi_ipc::ConfigCommand;

    const INITIAL_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const CANDIDATE_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder"]
"#;

    let dir = TestConfigDir::new("config-apply-pending-idle-ack");
    let store = dir.open_store("active", INITIAL_DOMAINS_CONFIG, INITIAL_STRATEGIES_CONFIG);
    let app = ServiceApp::new(None).with_config_store(store);
    let status = attach_test_data_path(&app, vec!["tls_split".to_owned()]);
    assert!(app.record_policy_snapshot_version(Some(1)));
    app.service_start().expect("service starts");

    let candidate_dir = dir.write_sources(
        "candidate",
        CANDIDATE_DOMAINS_CONFIG,
        CANDIDATE_STRATEGIES_CONFIG,
    );
    let candidate_arg = candidate_dir.to_string_lossy().into_owned();

    status.publish_without_ack();
    let first_ok = dispatch(
        &app,
        &request(
            970,
            Command::Config(ConfigCommand::Apply(candidate_arg.clone())),
        ),
    )
    .result
    .expect("first apply while idle succeeds with pending ack");
    assert_eq!(first_ok["applied"], serde_json::json!(false));
    assert_eq!(first_ok["old_version"], serde_json::json!(1));
    assert_eq!(first_ok["new_version"], serde_json::json!(2));
    assert_eq!(first_ok["store_version"], serde_json::json!(2));
    assert_eq!(first_ok["snapshot_version"], serde_json::json!(1));
    assert_eq!(first_ok["state"], serde_json::json!("pending"));
    assert_eq!(first_ok["persisted_version"], serde_json::json!(2));
    assert_eq!(status.replace_calls(), 1);
    assert_eq!(status.published_policy_version(), Some(2));
    assert_eq!(status.policy_snapshot().version, Some(1));

    let second_ok = dispatch(
        &app,
        &request(971, Command::Config(ConfigCommand::Apply(candidate_arg))),
    )
    .result
    .expect("repeat apply while idle ack is pending must be an idempotent no-op");
    assert_eq!(second_ok["applied"], serde_json::json!(false));
    assert_eq!(second_ok["old_version"], serde_json::json!(2));
    assert_eq!(second_ok["new_version"], serde_json::json!(2));
    assert_eq!(second_ok["store_version"], serde_json::json!(2));
    assert_eq!(second_ok["snapshot_version"], serde_json::json!(1));
    assert_eq!(status.replace_calls(), 1);
    assert_eq!(status.published_policy_version(), Some(2));
    assert_eq!(status.policy_snapshot().version, Some(1));

    app.service_stop().expect("service stops");
}

#[test]
fn config_preview_emits_semantic_diff_and_invalidates_learned_state() {
    use adpi_config::ConfigStore;
    use adpi_ipc::ConfigCommand;
    const STRATEGIES_BASE: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni"]
"#;

    const DOMAINS_BASE: &str = r#"version = 1

[[rules]]
pattern = "example.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "192.0.2.0/24"
action = "exclude"
"#;

    const STRATEGIES_CANDIDATE: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 25

[strategies.parameters]
split_positions = ["sni"]

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;

    const DOMAINS_CANDIDATE: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder"]

[[rules]]
pattern = "198.51.100.0/24"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

    let dir = TestConfigDir::new("config-preview-semantic-diff");
    let store = dir.open_store("active", DOMAINS_BASE, STRATEGIES_BASE);
    let app = ServiceApp::new(None).with_config_store(store.clone());

    let same_dir = dir.write_sources("same", DOMAINS_BASE, STRATEGIES_BASE);
    let same_preview = dispatch(
        &app,
        &request(
            980,
            Command::Config(ConfigCommand::Preview(
                same_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("preview for identical config succeeds");
    assert_eq!(same_preview["expected_version"], serde_json::json!(1));
    assert_eq!(same_preview["changed"], serde_json::json!(false));
    assert_eq!(same_preview["restart_required"], serde_json::json!(false));
    assert_eq!(
        same_preview["invalidates_learned_state"],
        serde_json::json!(false)
    );
    assert_eq!(
        same_preview["diff"]["service_changes"],
        serde_json::json!([])
    );
    assert_eq!(
        same_preview["diff"]["strategies_added"],
        serde_json::json!([])
    );
    assert_eq!(same_preview["diff"]["domains_added"], serde_json::json!([]));
    assert_eq!(
        same_preview["diff"]["ip_rules_added"],
        serde_json::json!([])
    );

    let cand_dir = dir.write_sources("candidate", DOMAINS_CANDIDATE, STRATEGIES_CANDIDATE);
    let cand_preview = dispatch(
        &app,
        &request(
            981,
            Command::Config(ConfigCommand::Preview(
                cand_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("preview for modified config succeeds");
    assert_eq!(cand_preview["expected_version"], serde_json::json!(1));
    assert_eq!(cand_preview["changed"], serde_json::json!(true));
    assert_eq!(
        cand_preview["invalidates_learned_state"],
        serde_json::json!(true)
    );
    assert_eq!(
        cand_preview["diff"]["strategies_added"],
        serde_json::json!(["tls_multidisorder"])
    );
    assert_eq!(
        cand_preview["diff"]["strategies_modified"],
        serde_json::json!(["tls_split"])
    );
    assert_eq!(
        cand_preview["diff"]["domains_added"],
        serde_json::json!(["youtube.com"])
    );
    assert_eq!(
        cand_preview["diff"]["domains_removed"],
        serde_json::json!(["example.com"])
    );
    assert_eq!(
        cand_preview["diff"]["ip_rules_added"],
        serde_json::json!(["198.51.100.0/24"])
    );
    assert_eq!(
        cand_preview["diff"]["ip_rules_removed"],
        serde_json::json!(["192.0.2.0/24"])
    );
    assert_eq!(
        cand_preview["diff"]["invalidates_learned_state"],
        serde_json::json!(true)
    );

    // Apply the candidate so `active.toml` exists in the store directory and
    // `cached_fingerprint` hashes `active.toml` instead of raw source files.
    let applied = dispatch(
        &app,
        &request(
            982,
            Command::Config(ConfigCommand::Apply(
                cand_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("apply candidate succeeds");
    assert_eq!(applied["new_version"], serde_json::json!(2));

    // Previewing an unchanged config (with comment, whitespace, and key-order-only edits)
    // after apply must NOT report a false-positive invalidation.
    const DOMAINS_COMMENTED_KEY_REORDERED: &str = r#"# comment-only change
version = 1

[[rules]]
action = "allow"
strategy_candidates = ["tls_multidisorder"]
pattern = "youtube.com"

# second rule with reordered keys
[[rules]]
strategy_candidates = ["tls_split"]
action = "allow"
pattern = "198.51.100.0/24"
"#;
    let same_after_apply_dir = dir.write_sources(
        "candidate-commented",
        DOMAINS_COMMENTED_KEY_REORDERED,
        STRATEGIES_CANDIDATE,
    );
    let same_after_apply = dispatch(
        &app,
        &request(
            983,
            Command::Config(ConfigCommand::Preview(
                same_after_apply_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("preview for unchanged config after apply succeeds");
    assert_eq!(same_after_apply["expected_version"], serde_json::json!(2));
    assert_eq!(same_after_apply["changed"], serde_json::json!(false));
    assert_eq!(
        same_after_apply["invalidates_learned_state"],
        serde_json::json!(false)
    );
    assert_eq!(
        same_after_apply["diff"]["service_changes"],
        serde_json::json!([])
    );
    assert_eq!(
        same_after_apply["diff"]["domains_added"],
        serde_json::json!([])
    );
    assert_eq!(
        same_after_apply["diff"]["domains_removed"],
        serde_json::json!([])
    );

    // Previewing a semantic service.toml change after apply must report
    // `changed: true`, `invalidates_learned_state: true`, and `service_changes`.
    let service_changed_dir =
        dir.write_sources("service-changed", DOMAINS_CANDIDATE, STRATEGIES_CANDIDATE);
    let current_narrow = store.current().service.filter.narrow_inbound;
    std::fs::write(
        service_changed_dir.join("service.toml"),
        format!(
            "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = false\nquic = false\nnarrow_inbound = {}\nports = [80, 443]\n",
            !current_narrow
        ),
    )
    .expect("write modified service.toml");
    let service_changed = dispatch(
        &app,
        &request(
            984,
            Command::Config(ConfigCommand::Preview(
                service_changed_dir.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("preview for service.toml change succeeds");
    assert_eq!(service_changed["expected_version"], serde_json::json!(2));
    assert_eq!(service_changed["changed"], serde_json::json!(true));
    assert_eq!(
        service_changed["invalidates_learned_state"],
        serde_json::json!(true)
    );
    assert_eq!(
        service_changed["diff"]["service_changes"],
        serde_json::json!(["filter.narrow_inbound"])
    );
}
