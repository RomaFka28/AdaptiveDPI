//! Contract tests for the read-only doctor probes.
//!
//! The fake probe records how often doctor asks for each observation. The
//! production wiring must probe the service once per run and load the
//! configuration once, because a second SCM query and a second file read can
//! observe a different machine state and change the verdict.

use std::sync::atomic::{AtomicUsize, Ordering};

use adpi_win::doctor::{
    decode_error_code, run, CheckStatus, ConfigCheck, ConfigObservation, ConflictReport,
    DefenderEventRecord, DoctorCause, DoctorProbes, DoctorReport, DoctorVerdict, DriverCheck,
    EnvironmentCheck, EventLogReport, FailOpenCheck, PathIssue, ScmEventRecord, ServiceCheck,
};
use adpi_win::service_manager::ServiceStartMode;

#[derive(Debug, Default)]
struct CountingProbes {
    service: AtomicUsize,
    config: AtomicUsize,
    fail_open: AtomicUsize,
}

impl DoctorProbes for CountingProbes {
    fn service(&self) -> ServiceCheck {
        self.service.fetch_add(1, Ordering::Relaxed);
        ServiceCheck::Running
    }

    fn driver(&self) -> DriverCheck {
        DriverCheck::Unknown
    }

    fn config(&self) -> ConfigObservation {
        self.config.fetch_add(1, Ordering::Relaxed);
        ConfigObservation {
            check: ConfigCheck::Valid,
            queue_capacity: Some(64),
            active_ts_strategies: Vec::new(),
        }
    }

    fn conflicts(&self) -> ConflictReport {
        ConflictReport::default()
    }

    fn fail_open(&self, service: ServiceCheck, queue_capacity: Option<u32>) -> FailOpenCheck {
        self.fail_open.fetch_add(1, Ordering::Relaxed);
        assert_eq!(service, ServiceCheck::Running);
        assert_eq!(queue_capacity, Some(64));
        FailOpenCheck::AdapterNotRunning
    }
}

#[test]
fn doctor_probes_service_and_config_exactly_once_per_run() {
    let probes = CountingProbes::default();

    let report = run(&probes);

    assert_eq!(probes.service.load(Ordering::Relaxed), 1);
    assert_eq!(probes.config.load(Ordering::Relaxed), 1);
    assert_eq!(probes.fail_open.load(Ordering::Relaxed), 1);
    assert_eq!(report.config, ConfigCheck::Valid);
    assert_eq!(report.fail_open, FailOpenCheck::AdapterNotRunning);
    assert_ne!(report.fail_open.status(), CheckStatus::Ok);
}

#[derive(Debug)]
struct CustomProbes {
    service: ServiceCheck,
    start_mode: Option<ServiceStartMode>,
    driver: DriverCheck,
    config: ConfigCheck,
    conflicts: ConflictReport,
    bfe: Option<ServiceCheck>,
    fail_open: FailOpenCheck,
    environment: Option<EnvironmentCheck>,
    event_log: Option<EventLogReport>,
}

impl Default for CustomProbes {
    fn default() -> Self {
        Self {
            service: ServiceCheck::Running,
            start_mode: Some(ServiceStartMode::DelayedAuto),
            driver: DriverCheck::Ready { major: 2, minor: 2 },
            config: ConfigCheck::Valid,
            conflicts: ConflictReport::checked(),
            bfe: Some(ServiceCheck::Running),
            fail_open: FailOpenCheck::Ready {
                queue_capacity: 4096,
            },
            environment: None,
            event_log: None,
        }
    }
}

impl DoctorProbes for CustomProbes {
    fn service(&self) -> ServiceCheck {
        self.service
    }
    fn service_start_mode(&self) -> Option<ServiceStartMode> {
        self.start_mode
    }
    fn driver(&self) -> DriverCheck {
        self.driver
    }
    fn config(&self) -> ConfigObservation {
        ConfigObservation {
            check: self.config.clone(),
            queue_capacity: Some(4096),
            active_ts_strategies: Vec::new(),
        }
    }
    fn conflicts(&self) -> ConflictReport {
        self.conflicts.clone()
    }
    fn bfe(&self) -> Option<ServiceCheck> {
        self.bfe
    }
    fn environment(&self) -> Option<EnvironmentCheck> {
        self.environment.clone()
    }
    fn event_log(&self) -> Option<EventLogReport> {
        self.event_log.clone()
    }
    fn fail_open(&self, _service: ServiceCheck, _queue_capacity: Option<u32>) -> FailOpenCheck {
        self.fail_open
    }
}

#[test]
fn doctor_cause_precedence_is_deterministic() {
    // Healthy baseline + unavailable event log must remain Healthy.
    let healthy = run(&CustomProbes {
        event_log: Some(EventLogReport {
            available: false,
            scm_events: Vec::new(),
            defender_events: Vec::new(),
            note: Some("access denied".to_owned()),
        }),
        ..CustomProbes::default()
    });
    assert_eq!(healthy.verdict(), DoctorVerdict::Healthy);
    assert_eq!(healthy.primary_cause, Some(DoctorCause::Healthy));

    // Defender quarantine outranks everything else.
    let defender = run(&CustomProbes {
        environment: Some(EnvironmentCheck {
            path_issues: vec![PathIssue::OneDrive],
            motw_files: vec!["WinDivert64.sys".to_owned()],
        }),
        event_log: Some(EventLogReport {
            available: true,
            scm_events: vec![ScmEventRecord {
                event_id: 7000,
                system_time: None,
                service_name: "AdaptiveDPI".to_owned(),
                raw_code: Some("1072".to_owned()),
                decoded_error: decode_error_code(1072),
            }],
            defender_events: vec![DefenderEventRecord {
                event_id: 1116,
                system_time: None,
                threat_name: Some("Test".to_owned()),
                matched_path: None,
            }],
            note: None,
        }),
        bfe: Some(ServiceCheck::Stopped),
        driver: DriverCheck::Missing,
        ..CustomProbes::default()
    });
    assert_eq!(
        defender.primary_cause,
        Some(DoctorCause::DefenderQuarantine)
    );
    assert_eq!(defender.verdict(), DoctorVerdict::Failed);

    // MotW outranks invalid install path.
    let motw = run(&CustomProbes {
        environment: Some(EnvironmentCheck {
            path_issues: vec![PathIssue::OneDrive],
            motw_files: vec!["adpi-service.exe".to_owned()],
        }),
        bfe: Some(ServiceCheck::Stopped),
        ..CustomProbes::default()
    });
    assert_eq!(motw.primary_cause, Some(DoctorCause::MarkOfTheWeb));

    // Invalid install path outranks 1072.
    let bad_path = run(&CustomProbes {
        environment: Some(EnvironmentCheck {
            path_issues: vec![PathIssue::UncPath],
            motw_files: Vec::new(),
        }),
        event_log: Some(EventLogReport {
            available: true,
            scm_events: vec![ScmEventRecord {
                event_id: 7000,
                system_time: None,
                service_name: "AdaptiveDPI".to_owned(),
                raw_code: Some("1072".to_owned()),
                decoded_error: decode_error_code(1072),
            }],
            defender_events: Vec::new(),
            note: None,
        }),
        ..CustomProbes::default()
    });
    assert_eq!(
        bad_path.primary_cause,
        Some(DoctorCause::InvalidInstallPath)
    );

    // 1072 outranks disabled / BFE stopped when service is NOT running.
    let delete_marked = run(&CustomProbes {
        service: ServiceCheck::Stopped,
        start_mode: Some(ServiceStartMode::Disabled),
        bfe: Some(ServiceCheck::Stopped),
        event_log: Some(EventLogReport {
            available: true,
            scm_events: vec![ScmEventRecord {
                event_id: 7024,
                system_time: None,
                service_name: "AdaptiveDPI".to_owned(),
                raw_code: Some("1072".to_owned()),
                decoded_error: decode_error_code(1072),
            }],
            defender_events: Vec::new(),
            note: None,
        }),
        ..CustomProbes::default()
    });
    assert_eq!(
        delete_marked.primary_cause,
        Some(DoctorCause::ServiceMarkedForDelete)
    );

    // Stale SCM events must NOT degrade a healthy Running service or mask BFE stopped.
    let stale_scm_running = run(&CustomProbes {
        service: ServiceCheck::Running,
        event_log: Some(EventLogReport {
            available: true,
            scm_events: vec![ScmEventRecord {
                event_id: 7000,
                system_time: None,
                service_name: "AdaptiveDPI".to_owned(),
                raw_code: Some("1072".to_owned()),
                decoded_error: decode_error_code(1072),
            }],
            defender_events: Vec::new(),
            note: None,
        }),
        ..CustomProbes::default()
    });
    assert_eq!(stale_scm_running.event_log_status(), CheckStatus::Ok);
    assert_eq!(stale_scm_running.verdict(), DoctorVerdict::Healthy);
    assert_eq!(stale_scm_running.primary_cause, Some(DoctorCause::Healthy));

    let stale_scm_masks_nothing = run(&CustomProbes {
        service: ServiceCheck::Running,
        bfe: Some(ServiceCheck::Stopped),
        event_log: Some(EventLogReport {
            available: true,
            scm_events: vec![ScmEventRecord {
                event_id: 7000,
                system_time: None,
                service_name: "AdaptiveDPI".to_owned(),
                raw_code: Some("1072".to_owned()),
                decoded_error: decode_error_code(1072),
            }],
            defender_events: Vec::new(),
            note: None,
        }),
        ..CustomProbes::default()
    });
    assert_eq!(
        stale_scm_masks_nothing.primary_cause,
        Some(DoctorCause::BfeStopped)
    );

    // Disabled outranks BFE stopped.
    let disabled = run(&CustomProbes {
        start_mode: Some(ServiceStartMode::Disabled),
        bfe: Some(ServiceCheck::Stopped),
        ..CustomProbes::default()
    });
    assert_eq!(disabled.primary_cause, Some(DoctorCause::ServiceDisabled));

    // BFE stopped outranks missing driver.
    let bfe = run(&CustomProbes {
        bfe: Some(ServiceCheck::Stopped),
        driver: DriverCheck::Missing,
        ..CustomProbes::default()
    });
    assert_eq!(bfe.primary_cause, Some(DoctorCause::BfeStopped));

    // Missing driver outranks conflicts and fail-open.
    let driver = run(&CustomProbes {
        driver: DriverCheck::Unsigned,
        fail_open: FailOpenCheck::AdapterNotRunning,
        ..CustomProbes::default()
    });
    assert_eq!(
        driver.primary_cause,
        Some(DoctorCause::DriverMissingOrUnsigned)
    );

    // Fail-open degraded when everything else is ok.
    let fail_open = run(&CustomProbes {
        fail_open: FailOpenCheck::AdapterNotRunning,
        ..CustomProbes::default()
    });
    assert_eq!(fail_open.primary_cause, Some(DoctorCause::FailOpenDegraded));
}

#[test]
fn legacy_doctor_report_json_still_deserializes_healthy() {
    let legacy = r#"{
        "service": { "state": "running" },
        "driver": { "state": "ready", "major": 2, "minor": 2 },
        "config": { "state": "valid" },
        "conflicts": {
            "checked": true,
            "zapret_service": null,
            "standalone_winws": null,
            "windivert_service": null
        },
        "fail_open": { "state": "ready", "queue_capacity": 4096 }
    }"#;
    let parsed: DoctorReport =
        serde_json::from_str(legacy).expect("legacy DoctorReport JSON must parse");
    assert_eq!(parsed.environment, None);
    assert_eq!(parsed.event_log, None);
    assert_eq!(parsed.primary_cause, None);
    assert_eq!(parsed.verdict(), DoctorVerdict::Healthy);
    assert_eq!(parsed.classify_cause(), DoctorCause::Healthy);
}
