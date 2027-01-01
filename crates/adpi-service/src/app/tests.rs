use super::*;
use adpi_config::{SystemClock, ACTIVE_FILE_NAME};

#[test]
fn summary_json_reports_omitted_details_instead_of_truncation() {
    let empty = SelectionView::new(false, Vec::new()).summary_json();
    assert_eq!(empty["domains"], json!([]));
    assert_eq!(empty["truncated"], json!(false));
    assert_eq!(empty["details_omitted"], json!(false));

    let populated = SelectionView::new(
        true,
        vec![DomainSelectionView {
            domain: "example.com".to_owned(),
            ipv4: None,
            active_strategy: Some("tls_split".to_owned()),
            last_switch_reason: None,
            name_source: None,
            switches: 0,
            probe_attempts: 0,
            probe_budget_remaining: 12,
            quarantined: Vec::new(),
            last_probe_outcome: "none".to_owned(),
            would_switch: None,
            switch_hold_reason: None,
            switch_budget_remaining: 0,
            dwell_remaining_secs: 0,
            success_guard_active: false,
            sweep_backoff_remaining_secs: 0,
            strategies: Vec::new(),
            strategies_truncated: false,
            traffic: None,
            traffic_losses: Vec::new(),
        }],
    )
    .summary_json();
    assert_eq!(populated["domains"], json!([]));
    assert_eq!(populated["total_domains"], json!(1));
    assert_eq!(
        populated["truncated"],
        json!(false),
        "an intentionally empty confirmation list is not truncation"
    );
    assert_eq!(populated["details_omitted"], json!(true));
}

#[test]
fn selection_json_includes_per_strategy_counters() {
    let view = SelectionView::new(
        false,
        vec![DomainSelectionView {
            domain: "example.com".to_owned(),
            ipv4: None,
            active_strategy: Some("tls_split".to_owned()),
            last_switch_reason: None,
            name_source: None,
            switches: 0,
            probe_attempts: 0,
            probe_budget_remaining: 12,
            quarantined: Vec::new(),
            last_probe_outcome: "none".to_owned(),
            would_switch: Some(super::WouldSwitchView {
                candidate: "tls_record_split".to_owned(),
                reason: "verdict".to_owned(),
                evidence: "tls_failing".to_owned(),
                budget_remaining: 5,
                age_seconds: 7,
            }),
            switch_hold_reason: Some(super::SwitchHoldReasonView {
                reason: "dwell_active".to_owned(),
                remaining_secs: Some(15),
            }),
            switch_budget_remaining: 5,
            dwell_remaining_secs: 15,
            success_guard_active: true,
            sweep_backoff_remaining_secs: 30,
            strategies: vec![super::StrategySelectionView {
                strategy: "tls_split".to_owned(),
                attempts: 4,
                successes: 3,
                success_ppm: Some(750_000),
                ttfb_micros: Some(12_500),
            }],
            strategies_truncated: true,
            traffic: None,
            traffic_losses: Vec::new(),
        }],
    );
    let value = view.to_json();
    assert_eq!(value["domains"][0]["strategies_truncated"], json!(true));
    assert!(
        value["domains"][0]["traffic"].is_null(),
        "no traffic is null, not a zero"
    );
    assert!(
        value["domains"][0].get("name_source").is_none(),
        "name_source is omitted from JSON when None"
    );
    let mut with_source = view.clone();
    with_source.domains[0].name_source = Some("tls_sni".to_owned());
    let with_source_json = with_source.to_json();
    assert_eq!(
        with_source_json["domains"][0]["name_source"],
        json!("tls_sni")
    );
    let mut measured = view.clone();
    measured.domains[0].traffic = Some(super::DomainTrafficView {
        attribution: "attributed".to_owned(),
        client_packets: 0,
        client_bytes_after_hello: 0,
        server_packets: 0,
        server_bytes_after_hello: 0,
        saturated: false,
    });
    let value = measured.to_json();
    assert_eq!(
        value["domains"][0]["traffic"]["attribution"],
        json!("attributed")
    );
    assert_eq!(
        value["domains"][0]["traffic"]["server_bytes_after_hello"],
        json!(0),
        "a measured zero stays a number"
    );
    assert_eq!(
        value["domains"][0]["would_switch"],
        json!({
            "candidate": "tls_record_split",
            "reason": "verdict",
            "evidence": "tls_failing",
            "budget_remaining": 5,
            "age_seconds": 7,
        })
    );
    assert_eq!(
        value["domains"][0]["strategies"][0],
        json!({
            "strategy": "tls_split",
            "attempts": 4,
            "successes": 3,
            "success_ppm": 750_000,
            "ttfb_micros": 12_500,
        })
    );
}

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const TEST_SERVICE: &str = "version = 1\n";

const TEST_STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const TEST_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

struct TestConfigDir(PathBuf);

impl TestConfigDir {
    fn new(name: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("adpi-app-{name}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn sources(&self, name: &str, domains: &str) -> PathBuf {
        let directory = self.0.join(name);
        fs::create_dir_all(&directory).expect("create configuration directory");
        fs::write(directory.join("service.toml"), TEST_SERVICE).expect("write service config");
        fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        fs::write(directory.join("strategies.toml"), TEST_STRATEGIES)
            .expect("write strategies config");
        directory
    }
}

impl Drop for TestConfigDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_store(directory: &Path) -> Arc<FileConfigStore> {
    Arc::new(
        FileConfigStore::open(directory, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    )
}

#[test]
fn status_json_reports_learning_provenance_and_fingerprint() {
    let temp = TestConfigDir::new("learning-status");
    let sources = temp.sources("store", TEST_DOMAINS);
    fs::write(
        sources.join("service.toml"),
        "version = 1\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\npassive_failover = true\nmax_switches_per_domain_per_hour = 6\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n\n[learning]\npassive_failover = false\n",
    )
    .expect("write learning service config");
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));

    let status = app.status_json();

    assert_eq!(status["voice_enabled"], false);
    assert_eq!(status["learning"]["passive_failover"], false);
    assert_eq!(status["learning"]["source"], "learning");
    assert_eq!(status["learning"]["learning_value"], false);
    assert_eq!(status["learning"]["limits_value"], true);
    assert_eq!(
        status["learning"]["fingerprint"].as_u64(),
        Some(crate::learned::fingerprint_for_directory(&sources))
    );
}

#[test]
fn status_json_reports_voice_enabled_from_config_store() {
    let app_without_store = ServiceApp::new(None);
    assert_eq!(
        app_without_store.status_json()["voice_enabled"],
        serde_json::Value::Null
    );

    let temp = TestConfigDir::new("voice-status");
    let sources = temp.sources("store", TEST_DOMAINS);
    fs::write(
        sources.join("service.toml"),
        "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = true\nquic = false\nports = [80, 443]\n\n[voice]\nenabled = true\n\n[voice.fake]\nttl = 0\nrepeats = 6\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\nmax_switches_per_domain_per_hour = 6\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n",
    )
    .expect("write voice service config");
    let app_enabled = ServiceApp::new(None).with_config_store(open_store(&sources));
    assert_eq!(app_enabled.status_json()["voice_enabled"], true);
}

#[test]
fn config_apply_locked_keeps_its_own_error_code() {
    let temp = TestConfigDir::new("locked");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    let _held = adpi_config::DirectoryLock::acquire(&sources).expect("acquire OS lock");

    let failure = app
        .config(&ConfigCommand::Apply(
            sources.to_string_lossy().into_owned(),
        ))
        .expect_err("a locked store rejects apply");

    assert_eq!(failure.code, "config_locked");
    assert!(
        failure.message.contains("locked"),
        "the lock detail must survive: {}",
        failure.message
    );
}

#[test]
fn config_apply_stale_snapshot_keeps_its_own_error_code() {
    let temp = TestConfigDir::new("stale");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    fs::write(sources.join(ACTIVE_FILE_NAME), b"version = 1\n")
        .expect("replace the active snapshot");

    let failure = app
        .config(&ConfigCommand::Apply(
            sources.to_string_lossy().into_owned(),
        ))
        .expect_err("an externally replaced snapshot rejects apply");

    assert_eq!(failure.code, "config_stale");
    assert!(
        failure.message.contains("expected version"),
        "the expected version must survive: {}",
        failure.message
    );
}

#[test]
fn config_apply_validation_keeps_the_issue_details() {
    let temp = TestConfigDir::new("validation");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    let candidate = temp.sources("candidate", "version = 1\n");

    let failure = app
        .config(&ConfigCommand::Apply(
            candidate.to_string_lossy().into_owned(),
        ))
        .expect_err("an empty allowlist is rejected");

    assert_eq!(failure.code, "invalid_config");
    assert!(
        failure.message.contains("at least one allow rule"),
        "the validation issue must survive: {}",
        failure.message
    );
}

#[test]
fn bounded_list_keeps_a_near_limit_list_and_marks_an_over_limit_one() {
    // Nine 10-byte entries cost 14 bytes each with array overhead.
    let near = BoundedList::new(vec!["a".repeat(10); 9], 16, 14 * 9);
    assert!(!near.truncated);
    assert_eq!(near.total, 9);
    assert_eq!(near.items.len(), 9);
    assert_eq!(near.marker(), "");

    let over_bytes = BoundedList::new(vec!["a".repeat(10); 10], 16, 14 * 9);
    assert!(over_bytes.truncated);
    assert_eq!(over_bytes.total, 10);
    assert_eq!(over_bytes.items.len(), 9);
    assert!(over_bytes.marker().contains("9 of 10"));

    let over_entries = BoundedList::new(vec!["x".to_owned(); 3], 2, usize::MAX);
    assert!(over_entries.truncated);
    assert_eq!(over_entries.total, 3);
    assert_eq!(over_entries.items.len(), 2);
}

struct ManySkippedRules {
    rules: Vec<String>,
}

impl DataPathStatus for ManySkippedRules {
    fn is_failed(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        true
    }

    fn is_paused(&self) -> bool {
        false
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        None
    }

    fn pause(&self) -> Result<(), String> {
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        CloseOutcome::Closed
    }

    fn skipped_rules(&self) -> Vec<String> {
        self.rules.clone()
    }
}

#[test]
fn status_treats_busy_calibration_gate_as_active_without_waiting_for_apply() {
    let app = Arc::new(ServiceApp::new(None));
    let gate = lock(&app.calibration_session);
    let client = Arc::clone(&app);
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let _ = tx.send(client.status().unwrap());
    });
    let status = rx.recv_timeout(std::time::Duration::from_secs(2));
    drop(gate);
    reader.join().unwrap();
    assert_eq!(
        status.expect("status blocked on apply")["calibration_active"],
        true
    );
    assert_eq!(app.status().unwrap()["calibration_active"], false);
}

#[test]
fn status_with_many_skipped_rules_stays_within_the_frame_limit() {
    let total = 10_000_usize;
    let rules = (0..total)
        .map(|index| {
            format!(
                "rule-{index}.example.com: the allowed domain is removed by the rule exclusions; it stays direct"
            )
        })
        .collect();
    let app = ServiceApp::new(None);
    app.attach_control_only(Arc::new(ManySkippedRules { rules }))
        .expect("control-only data path attaches");
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 1,
        command: Command::Status,
    };

    let response = dispatch(&app, &request);
    let value = response.result.as_ref().expect("status succeeds");
    assert_eq!(value["skipped_rules_total"], json!(total));
    assert_eq!(value["skipped_rules_truncated"], json!(true));

    let encoded = response.to_json().expect("response encodes");
    assert!(
        encoded.len() <= MAX_FRAME_SIZE,
        "status frame is {} bytes",
        encoded.len()
    );
}

#[test]
fn domains_list_with_many_rules_stays_within_the_frame_limit() {
    let total = 10_000_usize;
    let app = ServiceApp::new(None);
    {
        let mut domains = lock(&app.domains);
        for index in 0..total {
            domains.insert(format!("d{index:05}.example.com"));
        }
    }
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 2,
        command: Command::Domains(DomainCommand::List),
    };

    let response = dispatch(&app, &request);
    let value = response.result.as_ref().expect("domains list succeeds");
    assert_eq!(value["count"], json!(total));
    assert_eq!(value["domains_truncated"], json!(true));
    assert!(
        value["domains"]
            .as_array()
            .is_some_and(|items| items.len() < total),
        "the domain array must be capped"
    );

    let encoded = response.to_json().expect("response encodes");
    assert!(
        encoded.len() <= MAX_FRAME_SIZE,
        "domains frame is {} bytes",
        encoded.len()
    );
}

#[test]
fn doctor_preserves_conflict_probe_observation() {
    let app = ServiceApp::new(None);
    for conflicts in [ConflictReport::checked(), ConflictReport::default()] {
        let value = app
            .doctor_with_probes(
                DriverCheck::Missing,
                conflicts.clone(),
                None,
                None,
                None,
                None,
                None,
            )
            .expect("doctor succeeds without a driver");
        let report: DoctorReport = serde_json::from_value(value).expect("doctor report");
        assert_eq!(report.conflicts, conflicts);
        assert!(!matches!(report.driver, DriverCheck::Ready { .. }));
        assert!(!serde_json::to_string(&report.conflicts)
            .unwrap()
            .contains("Task"));
    }
}

#[test]
fn recovery_replaces_control_invalidates_calibration_and_stops_after_one_attempt() {
    struct Owner {
        control: Arc<dyn DataPathStatus>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl DataPathOwner for Owner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.control.clone()
        }
        fn stop(&mut self) {}
        fn worker_finished(&self) -> Option<bool> {
            Some(true)
        }
        fn restart(&mut self, cancelled: &dyn Fn() -> bool) -> Result<bool, String> {
            assert!(!cancelled());
            self.attempts.fetch_add(1, Ordering::SeqCst);
            self.control = Arc::new(ManySkippedRules {
                rules: vec!["active".into()],
            });
            Ok(true)
        }
    }
    let app = ServiceApp::new(None);
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    app.attach_data_path(Box::new(Owner {
        control: Arc::new(ManySkippedRules { rules: Vec::new() }),
        attempts: attempts.clone(),
    }))
    .unwrap();
    app.service_start().unwrap();
    let session = app.begin_calibration().unwrap();
    let token = session["session"].as_str().unwrap();
    *lock(&app.test_override_owner) = Some(TestOverrideOwner {
        lease: Some("old".into()),
        expires: Instant::now() + Duration::from_secs(30),
    });
    assert!(!app.recover_data_path(&|| true).unwrap());
    assert_eq!(attempts.load(Ordering::SeqCst), 0);
    assert!(app.recover_data_path(&|| false).unwrap());
    assert!(app.check_calibration(token).is_err());
    assert!(lock(&app.test_override_owner).is_none());
    assert_eq!(app.attached_status().unwrap().skipped_rules(), ["active"]);
    assert!(app.recover_data_path(&|| false).is_err());
    assert!(app.data_path_failed());
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[test]
fn service_doctor_reports_healthy_when_running_attached_and_probes_are_clean() {
    struct HealthyOwner(Arc<dyn DataPathStatus>);
    impl DataPathOwner for HealthyOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            Arc::clone(&self.0)
        }
        fn stop(&mut self) {}
    }

    let temp = TestConfigDir::new("doctor-healthy");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    app.attach_data_path(Box::new(HealthyOwner(Arc::new(ManySkippedRules {
        rules: Vec::new(),
    }))))
    .expect("attach data path");
    lock(&app.host).start().expect("service starts");

    let value = app
        .doctor_with_probes(
            DriverCheck::Ready { major: 2, minor: 2 },
            ConflictReport {
                checked: true,
                ..ConflictReport::default()
            },
            Some(adpi_win::service_manager::ServiceStartMode::DelayedAuto),
            None,
            None,
            None,
            None,
        )
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(value).expect("doctor report");
    assert_eq!(report.verdict(), adpi_win::doctor::DoctorVerdict::Healthy);
    assert_eq!(
        report.service_start_mode,
        Some(adpi_win::service_manager::ServiceStartMode::DelayedAuto)
    );
    // Synthetic doctor_with_probes stays isolated from live SCM/BFE probing.
    assert_eq!(report.bfe, None);
    assert!(matches!(
        report.fail_open,
        adpi_win::doctor::FailOpenCheck::Ready { .. }
    ));
    assert_eq!(
        report.primary_cause,
        Some(adpi_win::doctor::DoctorCause::Healthy)
    );
}

#[test]
fn doctor_with_probes_propagates_environment_event_log_and_primary_cause() {
    let app = ServiceApp::new(None);
    let env = EnvironmentCheck {
        path_issues: Vec::new(),
        motw_files: vec!["WinDivert64.sys".to_owned()],
    };
    let event_log = EventLogReport {
        available: true,
        scm_events: Vec::new(),
        defender_events: Vec::new(),
        note: None,
    };
    let value = app
        .doctor_with_probes(
            DriverCheck::Ready { major: 2, minor: 2 },
            ConflictReport::checked(),
            None,
            Some(ServiceCheck::Running),
            Some(env.clone()),
            Some(event_log.clone()),
            None,
        )
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(value).expect("doctor report");
    assert_eq!(report.environment, Some(env));
    assert_eq!(report.event_log, Some(event_log));
    assert_eq!(
        report.primary_cause,
        Some(adpi_win::doctor::DoctorCause::MarkOfTheWeb)
    );
}

#[test]
fn doctor_with_probes_propagates_tcp_timestamps_warning_and_cause() {
    struct HealthyOwner(Arc<dyn DataPathStatus>);
    impl DataPathOwner for HealthyOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            Arc::clone(&self.0)
        }
        fn stop(&mut self) {}
    }

    let temp = TestConfigDir::new("doctor-tcp-timestamps");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    app.attach_data_path(Box::new(HealthyOwner(Arc::new(ManySkippedRules {
        rules: Vec::new(),
    }))))
    .expect("attach data path");
    lock(&app.host).start().expect("service starts");

    let ts = adpi_win::doctor::evaluate_tcp_timestamps(
        &["tls_fake_ts_md5".to_owned()],
        adpi_win::doctor::Tcp1323RegistryState::Present(0),
    );
    let value = app
        .doctor_with_probes(
            DriverCheck::Ready { major: 2, minor: 2 },
            ConflictReport::checked(),
            Some(adpi_win::service_manager::ServiceStartMode::DelayedAuto),
            Some(ServiceCheck::Running),
            None,
            None,
            Some(ts.clone()),
        )
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(value).expect("doctor report");
    assert_eq!(report.tcp_timestamps, Some(ts));
    assert_eq!(
        report.primary_cause,
        Some(adpi_win::doctor::DoctorCause::TcpTimestampsDisabled)
    );
}

#[test]
fn config_apply_rejects_unc_path() {
    let temp = TestConfigDir::new("unc-apply");
    let sources = temp.sources("store", TEST_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    let failure = app
        .config(&ConfigCommand::Apply(r"\\127.0.0.1\share\cfg".to_owned()))
        .expect_err("UNC path must be rejected");
    assert_eq!(failure.code, "invalid_config");
}

#[test]
fn exclusive_override_rejects_other_clients_and_late_release() {
    struct OverrideStatus(Mutex<Option<String>>);
    impl DataPathStatus for OverrideStatus {
        fn is_failed(&self) -> bool {
            false
        }
        fn is_open(&self) -> bool {
            true
        }
        fn is_paused(&self) -> bool {
            false
        }
        fn close_outcome(&self) -> Option<CloseOutcome> {
            None
        }
        fn pause(&self) -> Result<(), String> {
            Ok(())
        }
        fn resume(&self) -> Result<(), String> {
            Ok(())
        }
        fn close(&self) -> CloseOutcome {
            CloseOutcome::Closed
        }
        fn set_test_override(&self, domain: &str, _: &str, _: Duration) -> Result<(), String> {
            *lock(&self.0) = Some(domain.to_owned());
            Ok(())
        }
        fn clear_test_override(&self) {
            *lock(&self.0) = None;
        }
    }
    struct Owner(Arc<OverrideStatus>);
    impl DataPathOwner for Owner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            self.0.clone()
        }
        fn stop(&mut self) {}
    }
    let status = Arc::new(OverrideStatus(Mutex::new(None)));
    let app = ServiceApp::new(None);
    app.attach_data_path(Box::new(Owner(status.clone())))
        .unwrap();
    let first = app
        .set_leased_test_override("first.example", "direct", 10)
        .unwrap();
    let first = first["lease"].as_str().unwrap();
    assert!(app
        .set_leased_test_override("second.example", "direct", 10)
        .is_err());
    assert!(app
        .set_test_override("second.example", "direct", 10)
        .is_err());
    assert!(app.clear_test_override().is_err());
    assert!(app.clear_leased_test_override("wrong").is_err());
    assert!(app
        .config(&ConfigCommand::Apply("unused".to_owned()))
        .is_err());
    assert_eq!(lock(&status.0).as_deref(), Some("first.example"));

    // Advance the lease clock without sleeping. The production selector also
    // expires its override independently using its own monotonic deadline.
    lock(&app.test_override_owner).as_mut().unwrap().expires =
        Instant::now() - Duration::from_secs(1);
    let second = app
        .set_leased_test_override("second.example", "direct", 10)
        .unwrap();
    let second = second["lease"].as_str().unwrap();
    assert_ne!(first, second);
    assert!(app.clear_leased_test_override(first).is_err());
    assert!(app.clear_test_override().is_err());
    assert_eq!(lock(&status.0).as_deref(), Some("second.example"));
    app.clear_leased_test_override(second).unwrap();
    assert_eq!(*lock(&status.0), None);

    assert!(app.begin_calibration().is_err());
    app.service_start().unwrap();
    assert_eq!(app.status().unwrap()["calibration_active"], false);
    let first_session = app.begin_calibration().unwrap();
    assert_eq!(app.status().unwrap()["calibration_active"], true);
    let first_session = first_session["session"].as_str().unwrap();
    assert!(app.begin_calibration().is_err());
    assert!(app
        .set_leased_test_override("other.example", "direct", 10)
        .is_err());
    assert!(app
        .set_test_override("other.example", "direct", 10)
        .is_err());
    let old = app
        .set_session_test_override(first_session, "first.example", "direct", 10)
        .unwrap();
    let old = old["lease"].as_str().unwrap();
    lock(&app.calibration_session).as_mut().unwrap().expires =
        Instant::now() - Duration::from_secs(1);
    assert!(app.check_calibration(first_session).is_err());
    assert_eq!(app.status().unwrap()["calibration_active"], false);
    let second_session = app.begin_calibration().unwrap();
    let second_session = second_session["session"].as_str().unwrap();
    let current = app
        .set_session_test_override(second_session, "second.example", "direct", 10)
        .unwrap();
    assert!(app.end_calibration(first_session).is_err());
    assert!(app.clear_leased_test_override(old).is_err());
    assert!(app
        .set_session_test_override(first_session, "other.example", "direct", 10)
        .is_err());
    assert!(app
        .config(&ConfigCommand::ApplyInCalibration {
            path: "unused".to_owned(),
            expected_version: 1,
            session: first_session.to_owned(),
        })
        .is_err());
    assert_eq!(lock(&status.0).as_deref(), Some("second.example"));
    app.clear_leased_test_override(current["lease"].as_str().unwrap())
        .unwrap();
    assert!(app.begin_calibration().is_err());
    app.end_calibration(second_session).unwrap();
    assert!(app.check_calibration(second_session).is_err());

    let paused_session = app.begin_calibration().unwrap();
    let paused_session = paused_session["session"].as_str().unwrap();
    app.set_session_test_override(paused_session, "first.example", "direct", 10)
        .unwrap();
    app.service_pause().unwrap();
    assert!(app.check_calibration(paused_session).is_err());
    assert!(app.begin_calibration().is_err());
    assert_eq!(*lock(&status.0), None);
    app.service_resume().unwrap();
    let resumed_session = app.begin_calibration().unwrap();
    assert_ne!(resumed_session["session"], paused_session);
}

#[test]
fn leased_override_commands_require_admin() {
    for command in [
        Command::SetLeasedTestOverride {
            domain: "example.com".to_owned(),
            strategy: "direct".to_owned(),
            ttl_secs: 5,
        },
        Command::ClearLeasedTestOverride {
            lease: "secret".to_owned(),
        },
    ] {
        assert!(command_requires_admin(&command));
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            command,
        };
        let decoded = Request::from_json(&request.to_json().unwrap()).unwrap();
        assert_eq!(decoded, request);
    }
}

#[test]
fn concurrent_config_apply_and_pause_do_not_deadlock() {
    let temp = TestConfigDir::new("apply-pause-deadlock");
    let sources = temp.sources("store", TEST_DOMAINS);
    let candidate = sources.to_string_lossy().into_owned();
    let app = Arc::new(ServiceApp::new(None).with_config_store(open_store(&sources)));

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let app_apply = Arc::clone(&app);
    let tx_apply = done_tx.clone();
    let apply_handle = std::thread::spawn(move || {
        for _ in 0..30 {
            let _ = app_apply.config(&ConfigCommand::Apply(candidate.clone()));
        }
        let _ = tx_apply.send("apply");
    });

    let app_pause = Arc::clone(&app);
    let tx_pause = done_tx;
    let pause_handle = std::thread::spawn(move || {
        for _ in 0..30 {
            let _ = app_pause.pause();
            let _ = app_pause.resume();
        }
        let _ = tx_pause.send("pause");
    });

    for _ in 0..2 {
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("concurrent apply and pause deadlocked");
    }
    apply_handle.join().expect("apply thread panicked");
    pause_handle.join().expect("pause thread panicked");
}

#[test]
fn status_json_reports_pause_origin_driver_handle_and_monotonic_state_seq() {
    struct MockStatus {
        open: AtomicBool,
        paused: AtomicBool,
        outcome: Mutex<Option<CloseOutcome>>,
    }

    impl DataPathStatus for MockStatus {
        fn is_failed(&self) -> bool {
            self.outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some_and(|o| o.is_failed())
        }
        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }
        fn is_paused(&self) -> bool {
            self.paused.load(Ordering::SeqCst)
        }
        fn is_closing(&self) -> bool {
            false
        }
        fn is_self_closed(&self) -> bool {
            false
        }
        fn close_outcome(&self) -> Option<CloseOutcome> {
            *self
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        fn close(&self) -> CloseOutcome {
            self.open.store(false, Ordering::SeqCst);
            *self
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CloseOutcome::Closed);
            CloseOutcome::Closed
        }
        fn pause(&self) -> Result<(), String> {
            self.paused.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn resume(&self) -> Result<(), String> {
            self.paused.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockOwner {
        status: Arc<MockStatus>,
        fail_close: bool,
    }

    impl DataPathOwner for MockOwner {
        fn status(&self) -> Arc<dyn DataPathStatus> {
            let status: Arc<MockStatus> = Arc::clone(&self.status);
            status
        }
        fn stop(&mut self) {
            self.status.open.store(false, Ordering::SeqCst);
            *self
                .status
                .outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(if self.fail_close {
                CloseOutcome::Failed
            } else {
                CloseOutcome::Closed
            });
        }
    }

    let app = ServiceApp::new(None);
    let initial = app.status_json();
    assert_eq!(initial["pause_origin"], json!("none"));
    assert_eq!(initial["driver_handle"], json!("not_loaded"));
    let seq0 = initial["state_seq"].as_u64().expect("state_seq u64");

    let status_ok = Arc::new(MockStatus {
        open: AtomicBool::new(true),
        paused: AtomicBool::new(false),
        outcome: Mutex::new(None),
    });
    app.attach_owned_data_path(Box::new(MockOwner {
        status: Arc::clone(&status_ok),
        fail_close: false,
    }))
    .expect("attach");
    let seq1 = app.status_json()["state_seq"].as_u64().unwrap();
    assert!(seq1 > seq0);

    app.service_start().expect("start");
    let running = app.status_json();
    assert_eq!(running["pause_origin"], json!("none"));
    assert_eq!(running["driver_handle"], json!("open_active"));
    let seq2 = running["state_seq"].as_u64().unwrap();
    assert!(seq2 > seq1);

    // Manual pause keeps handle open_paused_direct and increments state_seq.
    app.service_pause().expect("manual pause");
    let paused = app.status_json();
    assert_eq!(paused["pause_origin"], json!("manual"));
    assert_eq!(paused["driver_handle"], json!("open_paused_direct"));
    let seq3 = paused["state_seq"].as_u64().unwrap();
    assert!(seq3 > seq2);

    // VPN probe clear must NOT override manual pause.
    let vpn_clear = adpi_win::vpn::VpnProbeReport {
        checked: true,
        ..adpi_win::vpn::VpnProbeReport::default()
    };
    app.apply_vpn_probe(&vpn_clear);
    let still_manual = app.status_json();
    assert_eq!(still_manual["pause_origin"], json!("manual"));
    assert_eq!(still_manual["paused"], json!(true));
    assert_eq!(still_manual["state_seq"].as_u64().unwrap(), seq3);

    // Resume clears manual pause.
    app.service_resume().expect("resume");
    let resumed = app.status_json();
    assert_eq!(resumed["pause_origin"], json!("none"));
    assert_eq!(resumed["driver_handle"], json!("open_active"));
    let seq4 = resumed["state_seq"].as_u64().unwrap();
    assert!(seq4 > seq3);

    // Clean stop releases driver handle.
    app.service_stop().expect("stop");
    let stopped = app.status_json();
    assert_eq!(stopped["driver_handle"], json!("released"));
    let seq5 = stopped["state_seq"].as_u64().unwrap();
    assert!(seq5 > seq4);

    // Failed close reports failed_leaked.
    let leak_app = ServiceApp::new(None);
    let status_fail = Arc::new(MockStatus {
        open: AtomicBool::new(true),
        paused: AtomicBool::new(false),
        outcome: Mutex::new(None),
    });
    leak_app
        .attach_owned_data_path(Box::new(MockOwner {
            status: status_fail,
            fail_close: true,
        }))
        .expect("attach leak");
    leak_app.service_start().expect("start leak");
    assert!(leak_app.service_stop().is_err());
    assert_eq!(
        leak_app.status_json()["driver_handle"],
        json!("failed_leaked")
    );
}

#[test]
fn vpn_auto_pause_sets_origin_and_auto_resumes_when_cleared() {
    let temp = TestConfigDir::new("vpn-pause-origin");
    let sources = temp.sources("store", TEST_DOMAINS);
    fs::write(
        sources.join("service.toml"),
        "version = 1\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\npassive_failover = true\nvpn_auto_pause = true\nmax_switches_per_domain_per_hour = 6\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n",
    )
    .expect("write vpn_auto_pause service config");

    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    app.service_start().expect("start");
    let seq_start = app.status_json()["state_seq"].as_u64().unwrap();

    let vpn_active = adpi_win::vpn::VpnProbeReport {
        checked: true,
        vpn_adapters: vec!["tun0".to_owned()],
        best_route_via_vpn: true,
        ..adpi_win::vpn::VpnProbeReport::default()
    };
    app.apply_vpn_probe(&vpn_active);
    let auto_paused = app.status_json();
    assert_eq!(auto_paused["pause_origin"], json!("vpn_auto"));
    assert_eq!(auto_paused["paused"], json!(true));
    let seq_paused = auto_paused["state_seq"].as_u64().unwrap();
    assert!(seq_paused > seq_start);

    let vpn_clear = adpi_win::vpn::VpnProbeReport {
        checked: true,
        ..adpi_win::vpn::VpnProbeReport::default()
    };
    app.apply_vpn_probe(&vpn_clear);
    let auto_resumed = app.status_json();
    assert_eq!(auto_resumed["pause_origin"], json!("none"));
    assert_eq!(auto_resumed["paused"], json!(false));
    assert!(auto_resumed["state_seq"].as_u64().unwrap() > seq_paused);
}

#[test]
fn vpn_auto_pause_with_maintenance_control_bumps_state_seq_on_every_origin_change() {
    struct NoopControl;
    impl MaintenanceControl for NoopControl {
        fn pause(&self) -> Result<(), String> {
            Ok(())
        }
        fn resume(&self) -> Result<(), String> {
            Ok(())
        }
    }

    let temp = TestConfigDir::new("vpn-pause-control-seq");
    let sources = temp.sources("store", TEST_DOMAINS);
    fs::write(
        sources.join("service.toml"),
        "version = 1\n\n[limits]\nstart_mode = \"demand\"\nauto_switch = false\npassive_failover = true\nvpn_auto_pause = true\nmax_switches_per_domain_per_hour = 6\nmin_dwell_seconds = 60\nhandshake_budget_micros = 5000\n\n[limits.updates]\nmode = \"automatic\"\nsource = \"github_releases\"\n",
    )
    .expect("write vpn_auto_pause service config");

    let app = ServiceApp::new(None).with_config_store(open_store(&sources));
    app.attach_maintenance(Arc::new(NoopControl));
    app.service_start().expect("start");
    let seq0 = app.status_json()["state_seq"].as_u64().unwrap();

    // None -> VpnAuto via Some(control)
    let vpn_active = adpi_win::vpn::VpnProbeReport {
        checked: true,
        vpn_adapters: vec!["tun0".to_owned()],
        best_route_via_vpn: true,
        ..adpi_win::vpn::VpnProbeReport::default()
    };
    app.apply_vpn_probe(&vpn_active);
    let vpn_status = app.status_json();
    assert_eq!(vpn_status["pause_origin"], json!("vpn_auto"));
    let seq1 = vpn_status["state_seq"].as_u64().unwrap();
    assert!(seq1 > seq0);

    // VpnAuto -> Manual via App::pause() Some(control)
    app.pause().expect("manual pause override");
    let manual_status = app.status_json();
    assert_eq!(manual_status["pause_origin"], json!("manual"));
    let seq2 = manual_status["state_seq"].as_u64().unwrap();
    assert!(seq2 > seq1);

    // Manual -> None via App::resume() Some(control)
    app.resume().expect("manual resume");
    let resumed_status = app.status_json();
    assert_eq!(resumed_status["pause_origin"], json!("none"));
    let seq3 = resumed_status["state_seq"].as_u64().unwrap();
    assert!(seq3 > seq2);
}
