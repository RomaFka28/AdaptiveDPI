//! Doctor-контракты: проблемы сервиса, драйвера, подписи, конфликтов и конфигурации.
//!
//! Все проверки идут через `StaticProbes` или временные файлы: реальные SCM,
//! драйвер, процессы и Event Log в тестах не опрашиваются и не регистрируются.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use adpi_cli::doctor::{
    exit_code, from_ipc_value, is_report_output, parse_json, render_json, render_text, run, run_ipc,
};
use adpi_cli::{parse, run_with_output, ExitCode};
use adpi_config::{ConfigStore, FileConfigStore, SystemClock};
use adpi_ipc::{
    decode_frame, encode_frame, Command, IpcTransport, ProtocolError, RecvFrame, Request, Response,
    PROTOCOL_VERSION,
};
use adpi_win::doctor::{
    run as run_doctor, CheckStatus, ConfigCheck, ConfigProblem, ConflictReport, DoctorProbes,
    DoctorReport, DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck, StaticProbes,
    SystemProbes,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("adpi-doctor-{name}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn healthy() -> StaticProbes {
    StaticProbes::new(
        ServiceCheck::Running,
        DriverCheck::Ready { major: 2, minor: 2 },
        ConfigCheck::Valid,
        ConflictReport::checked(),
        FailOpenCheck::Ready {
            queue_capacity: 4096,
        },
    )
}

fn healthy_report() -> DoctorReport {
    run_doctor(&healthy())
}

#[test]
fn healthy_system_reports_no_findings() {
    let report = run_doctor(&healthy());

    assert_eq!(report.verdict(), DoctorVerdict::Healthy);
    assert_eq!(report.service.status(), CheckStatus::Ok);
    assert_eq!(report.driver.status(), CheckStatus::Ok);
    assert_eq!(report.config.status(), CheckStatus::Ok);
    assert_eq!(report.conflicts.status(), CheckStatus::Ok);
    assert_eq!(report.fail_open.status(), CheckStatus::Ok);
    assert_eq!(exit_code(&report), ExitCode::Ok);

    let text = render_text(&report);
    assert!(text.contains("driver: ok"), "{text}");
    assert!(text.contains("verdict: healthy"), "{text}");
}

#[test]
fn doctor_reports_unavailable_dns_fallback_and_accepts_legacy_reports() {
    let report = healthy_report();
    let mut json: serde_json::Value = serde_json::from_str(&render_json(&report).unwrap()).unwrap();
    assert_eq!(json["dns_fallback"], "no-observation-source");
    assert!(render_text(&report).contains("dns fallback: no observation source"));

    json.as_object_mut().unwrap().remove("dns_fallback");
    let (code, text) = run_ipc(json, false).unwrap();
    assert_eq!(code, ExitCode::Ok);
    assert!(text.contains("dns fallback: unknown"));
}

#[test]
fn missing_driver_is_an_error() {
    let probes = healthy().with_driver(DriverCheck::Missing);
    let report = run_doctor(&probes);

    assert_eq!(report.driver.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);
    assert_eq!(exit_code(&report), ExitCode::Runtime);

    let text = render_text(&report);
    assert!(text.contains("driver: error"), "{text}");
    assert!(text.contains("missing"), "{text}");
}

#[test]
fn driver_access_denied_is_an_error() {
    let probes = healthy().with_driver(DriverCheck::AccessDenied);
    let report = run_doctor(&probes);

    assert_eq!(report.driver.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);
    let text = render_text(&report);
    assert!(text.contains("driver: error"), "{text}");
    assert!(text.contains("access denied"), "{text}");
}

#[test]
fn service_access_denied_is_an_error() {
    let probes = healthy().with_service(ServiceCheck::AccessDenied);
    let report = run_doctor(&probes);

    assert_eq!(report.service.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);
    assert!(render_text(&report).contains("access denied"));
}

#[test]
fn invalid_driver_signature_is_an_error() {
    let probes = healthy().with_driver(DriverCheck::InvalidSignature);
    let report = run_doctor(&probes);

    assert_eq!(report.driver.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);
    let text = render_text(&report);
    assert!(text.contains("driver: error"), "{text}");
    assert!(text.contains("signature"), "{text}");
}

#[test]
fn running_zapret_service_is_a_conflict_warning() {
    let conflicts = ConflictReport {
        checked: true,
        zapret_service: Some("zapret".to_owned()),
        ..ConflictReport::default()
    };
    let report = run_doctor(&healthy().with_conflicts(conflicts));

    assert_eq!(report.conflicts.status(), CheckStatus::Warning);
    assert_eq!(report.verdict(), DoctorVerdict::Degraded);
    assert_eq!(exit_code(&report), ExitCode::Runtime);
    assert!(render_text(&report).contains("zapret"));
}

#[test]
fn standalone_winws_is_a_conflict_warning() {
    let conflicts = ConflictReport {
        checked: true,
        standalone_winws: Some(4242),
        ..ConflictReport::default()
    };
    let report = run_doctor(&healthy().with_conflicts(conflicts));

    assert_eq!(report.conflicts.status(), CheckStatus::Warning);
    let text = render_text(&report);
    assert!(text.contains("winws"), "{text}");
    assert!(text.contains("4242"), "{text}");
}

#[test]
fn conflicting_windivert_service_is_an_error() {
    let conflicts = ConflictReport {
        checked: true,
        windivert_service: Some("WinDivert".to_owned()),
        ..ConflictReport::default()
    };
    let report = run_doctor(&healthy().with_conflicts(conflicts));

    assert_eq!(report.conflicts.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);
    assert!(render_text(&report).contains("WinDivert"));
}

#[test]
fn unperformed_conflict_check_is_a_warning_not_a_pass() {
    let report = run_doctor(&healthy().with_conflicts(ConflictReport::default()));

    assert_eq!(report.conflicts.status(), CheckStatus::Warning);
    assert_eq!(report.verdict(), DoctorVerdict::Degraded);
}

#[test]
fn invalid_configuration_is_reported_without_domain_names() {
    let probes = healthy().with_config(ConfigCheck::Invalid {
        problems: vec![
            ConfigProblem::InvalidPattern,
            ConfigProblem::UnknownStrategy,
        ],
    });
    let report = run_doctor(&probes);

    assert_eq!(report.config.status(), CheckStatus::Error);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);

    let text = render_text(&report);
    assert!(text.contains("config: error"), "{text}");
    assert!(text.contains("invalid_pattern"), "{text}");

    let json = render_json(&report).unwrap();
    assert!(json.contains("invalid_pattern"), "{json}");
    assert!(!json.contains("discord.com"), "{json}");
    assert!(!json.contains("domains["), "{json}");
}

#[test]
fn invalid_configuration_on_disk_is_reported_without_domain_names() {
    let dir = temp_dir("config");
    fs::write(dir.join("service.toml"), "version = 1\n").unwrap();
    fs::write(
        dir.join("domains.toml"),
        "version = 1\n\n[[rules]]\npattern = \"blocked.example\"\naction = \"allow\"\nstrategy_candidates = [\"missing_strategy\"]\n",
    )
    .unwrap();
    fs::write(
        dir.join("strategies.toml"),
        "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n",
    )
    .unwrap();

    let probes = SystemProbes::new(&dir, dir.join("absent-driver.sys"));
    let report = run_doctor(&probes);

    match &report.config {
        ConfigCheck::Invalid { problems } => {
            assert!(
                problems.contains(&ConfigProblem::UnknownStrategy),
                "{problems:?}"
            );
        }
        other => panic!("expected invalid config, got {other:?}"),
    }
    assert_eq!(report.driver, DriverCheck::Missing);
    assert_eq!(report.verdict(), DoctorVerdict::Failed);

    let json = render_json(&report).unwrap();
    assert!(!json.contains("blocked.example"), "{json}");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn corrupt_active_snapshot_is_reported_instead_of_panicking() {
    let dir = temp_dir("corrupt-active");
    fs::write(dir.join(adpi_config::ACTIVE_FILE_NAME), "version = [").unwrap();

    let probes = SystemProbes::new(&dir, dir.join("absent-driver.sys"));
    let report = run_doctor(&probes);

    match &report.config {
        ConfigCheck::Invalid { problems } => {
            // Битый active-снимок загрузчик помечает как IncompatibleSnapshot,
            // а не общим Parse. Проверяется главное: отчёт есть, паники нет.
            assert!(
                problems.contains(&ConfigProblem::IncompatibleSnapshot),
                "{problems:?}"
            );
        }
        other => panic!("expected invalid config, got {other:?}"),
    }
    assert_eq!(report.verdict(), DoctorVerdict::Failed);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn doctor_report_is_repeatable_for_identical_probes() {
    let probes = healthy().with_service(ServiceCheck::Stopped);
    let first = run_doctor(&probes);
    let second = run_doctor(&probes);

    assert_eq!(first, second);
    assert_eq!(probes.service(), ServiceCheck::Stopped);
    assert_eq!(first.verdict(), DoctorVerdict::Degraded);
}

#[test]
fn report_json_round_trips_through_the_cli_contract() {
    let probes = healthy()
        .with_driver(DriverCheck::Missing)
        .with_fail_open(FailOpenCheck::AdapterNotRunning);
    let report = run_doctor(&probes);

    let json = render_json(&report).unwrap();
    let decoded = parse_json(&json).unwrap();

    assert_eq!(decoded, report);
    assert!(json.contains("\"driver\""), "{json}");
    assert!(json.contains("\"verdict\""), "{json}");
}

#[test]
fn system_probes_inspect_the_active_snapshot_when_it_exists() {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let dir = temp_dir("active");
    for name in ["service.toml", "domains.toml", "strategies.toml"] {
        fs::copy(source.join(name), dir.join(name)).unwrap();
    }

    // Персистируем изменённый снимок: apply неизменного bundle не пишет
    // active.toml, потому что это no-op.
    let store = FileConfigStore::open(&dir, Arc::new(SystemClock::new())).unwrap();
    let mut bundle = (*store.current()).clone();
    bundle.service.queue.capacity += 1;
    store.apply(bundle).unwrap();
    assert!(dir.join(adpi_config::ACTIVE_FILE_NAME).is_file());

    // Источники после apply намеренно ломаем: doctor обязан читать active.toml,
    // иначе он покажет не ту конфигурацию, которая реально активна.
    for name in ["service.toml", "domains.toml", "strategies.toml"] {
        fs::write(dir.join(name), "not valid toml").unwrap();
    }

    let probes = SystemProbes::new(&dir, dir.join("absent-driver.sys"));
    let report = run_doctor(&probes);

    assert_eq!(report.config, ConfigCheck::Valid);
    assert_eq!(report.driver, DriverCheck::Missing);

    let _ = fs::remove_dir_all(dir);
}

/// Транспорт, который отвечает заранее заданным значением и запоминает запрос.
struct ReportReplyTransport {
    requests: Vec<Request>,
    value: serde_json::Value,
    reply: VecDeque<Vec<u8>>,
}

impl ReportReplyTransport {
    fn new(value: serde_json::Value) -> Self {
        Self {
            requests: Vec::new(),
            value,
            reply: VecDeque::new(),
        }
    }
}

impl IpcTransport for ReportReplyTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        let payload = decode_frame(frame)?;
        let request = Request::from_json(std::str::from_utf8(payload).unwrap())?;
        let response = Response::success(request.request_id, self.value.clone());
        self.requests.push(request);
        self.reply
            .push_back(encode_frame(response.to_json()?.as_bytes())?);
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        Ok(self
            .reply
            .pop_front()
            .map_or(RecvFrame::WouldBlock, RecvFrame::Frame))
    }

    fn close(&mut self) {}
}

#[test]
fn doctor_over_ipc_renders_the_report_and_uses_its_verdict() {
    let cli = parse(["adpi", "doctor"]).unwrap();
    let mut transport = ReportReplyTransport::new(serde_json::to_value(healthy_report()).unwrap());

    let (code, output) = run_with_output(&cli, &mut transport);

    assert_eq!(code, ExitCode::Ok);
    assert!(output.contains("AdaptiveDPI doctor"), "{output}");
    assert!(output.contains("verdict: healthy"), "{output}");
    assert_eq!(transport.requests[0].command, Command::Doctor);
    assert!(is_report_output(&output, false));
}

#[test]
fn doctor_over_ipc_json_is_the_same_report_with_a_verdict() {
    let cli = parse(["adpi", "doctor", "--json"]).unwrap();
    let expected = healthy_report();
    let mut transport = ReportReplyTransport::new(serde_json::to_value(&expected).unwrap());

    let (code, output) = run_with_output(&cli, &mut transport);

    assert_eq!(code, ExitCode::Ok);
    assert_eq!(parse_json(&output).unwrap(), expected);
    assert!(output.contains("\"verdict\""), "{output}");
    assert!(is_report_output(&output, true));
}

#[test]
fn doctor_over_ipc_rejects_a_schema_mismatch_with_a_runtime_error() {
    let cli = parse(["adpi", "doctor"]).unwrap();
    let mut transport = ReportReplyTransport::new(serde_json::json!({ "service": "running" }));

    let (code, output) = run_with_output(&cli, &mut transport);

    assert_eq!(code, ExitCode::Runtime);
    assert!(output.contains("DoctorReport"), "{output}");
    assert!(!is_report_output(&output, false));
}

#[test]
fn service_doctor_response_parses_through_the_cli_contract() {
    let app = adpi_service::ServiceApp::new(None);
    app.service_start().expect("service starts");
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 9,
        command: Command::Doctor,
    };

    let response = adpi_service::dispatch(&app, &request);
    let report = from_ipc_value(response.result.unwrap()).expect("service returns a report");

    assert_eq!(report.service, ServiceCheck::Running);
    assert!(matches!(
        report.verdict(),
        DoctorVerdict::Degraded | DoctorVerdict::Failed
    ));
    let (code, text) = run_ipc(serde_json::to_value(&report).unwrap(), false).unwrap();
    assert_eq!(code, ExitCode::Runtime);
    let expected = match report.verdict() {
        DoctorVerdict::Degraded => "verdict: degraded",
        DoctorVerdict::Failed => "verdict: failed",
        DoctorVerdict::Healthy => unreachable!(),
    };
    assert!(text.contains(expected), "{text}");
}

#[test]
fn service_doctor_response_includes_primary_cause_and_renders_issue_report() {
    let app = adpi_service::ServiceApp::new(None);
    app.service_start().expect("service starts");
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 10,
        command: Command::Doctor,
    };

    let response = adpi_service::dispatch(&app, &request);
    let value = response.result.expect("doctor succeeds");
    assert!(
        value.get("primary_cause").is_some_and(|v| !v.is_null()),
        "IPC doctor JSON must include primary_cause: {value}"
    );
    let report = from_ipc_value(value).expect("service returns a report");
    assert_eq!(report.primary_cause, Some(report.classify_cause()));
    let issue = adpi_cli::doctor::render_issue_report(&report);
    assert!(issue.contains("primary_cause:"), "{issue}");
}

#[test]
fn cli_run_renders_text_and_json_with_matching_exit_codes() {
    let probes = healthy().with_config(ConfigCheck::Invalid {
        problems: vec![ConfigProblem::UnsafeTransport],
    });

    let (text_code, text) = run(&probes, false).unwrap();
    assert_eq!(text_code, ExitCode::Runtime);
    assert!(text.contains("config: error"), "{text}");
    assert!(text.contains("verdict: failed"), "{text}");

    let (json_code, json) = run(&probes, true).unwrap();
    assert_eq!(json_code, ExitCode::Runtime);
    let decoded = parse_json(&json).unwrap();
    assert_eq!(decoded.config.status(), CheckStatus::Error);
}

#[test]
fn doctor_renders_tcp_timestamps_in_text_issue_report_and_json() {
    let mut report = healthy_report();
    report.tcp_timestamps = Some(adpi_win::doctor::evaluate_tcp_timestamps(
        &["tls_fake_ts_md5".to_owned()],
        adpi_win::doctor::Tcp1323RegistryState::Present(0),
    ));
    let text = render_text(&report);
    assert!(text.contains("tcp-timestamps: warning"), "{text}");
    assert!(text.contains("tcp-timestamps hint:"), "{text}");

    let issue = adpi_cli::doctor::render_issue_report(&report);
    assert!(
        issue.contains("tcp_timestamps: status=warning enabled=false readable=true value=0"),
        "{issue}"
    );

    let json = render_json(&report).expect("json");
    let decoded = parse_json(&json).expect("round-trip");
    assert_eq!(decoded.tcp_timestamps, report.tcp_timestamps);
}
