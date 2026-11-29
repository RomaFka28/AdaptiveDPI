//! Doctor-контракты: проблемы сервиса, драйвера, подписи, конфликтов и конфигурации.
//!
//! Все проверки идут через `StaticProbes` или временные файлы: реальные SCM,
//! драйвер, процессы и Event Log в тестах не опрашиваются и не регистрируются.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_cli::doctor::{exit_code, parse_json, render_json, render_text, run};
use adpi_cli::ExitCode;
use adpi_win::doctor::{
    run as run_doctor, CheckStatus, ConfigCheck, ConfigProblem, ConflictReport, DoctorProbes,
    DoctorVerdict, DriverCheck, FailOpenCheck, ServiceCheck, StaticProbes, SystemProbes,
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
    StaticProbes::test_fixture()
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
fn invalid_configuration_on_disk_is_detected_read_only() {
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
fn doctor_run_is_repeatable_and_read_only() {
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
