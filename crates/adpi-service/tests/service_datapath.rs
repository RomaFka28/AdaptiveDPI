#![cfg(windows)]

//! Service data-path attachment tests.
//!
//! The tests use a fake owner that closes a fake handle and joins a real
//! worker thread, so no vendor DLL, driver or WinDivert handle is involved.
//! They drive the public ServiceApp lifecycle and assert that status fields
//! match the real state.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use adpi_config::{FileConfigStore, SystemClock};
use adpi_ipc::{Command, ConfigCommand, Request, MAX_FRAME_SIZE, PROTOCOL_VERSION};
use adpi_service::app::dispatch;
use adpi_service::app::{
    DomainSelectionView, QuarantinedStrategyView, SelectionView, StrategySelectionView,
};
use adpi_service::{
    App, DataPathAttachError, DataPathOwner, DataPathStatus, ServiceApp, ServiceError,
};
use adpi_win::metrics::SUCCESS_METRIC;
use adpi_win::{CloseOutcome, Metrics, PolicySnapshot, RuleCounts};

/// Ordered journal shared by the fake composition.
#[derive(Clone, Debug, Default)]
struct Log {
    entries: Arc<Mutex<Vec<String>>>,
}

impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry.into());
    }

    fn snapshot(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn index(&self, entry: &str) -> Option<usize> {
        self.snapshot().iter().position(|line| line == entry)
    }
}

/// Fake control surface with a real close outcome and a real pause flag.
#[derive(Debug)]
struct FakeStatus {
    log: Log,
    open: AtomicBool,
    paused: AtomicBool,
    failed: AtomicBool,
    outcome: Mutex<Option<CloseOutcome>>,
    close_result: CloseOutcome,
    snapshot: Mutex<PolicySnapshot>,
    selection: Mutex<SelectionView>,
    full_selection: Mutex<Option<adpi_core::selection::SelectionStatus>>,
}

impl FakeStatus {
    fn new(log: Log, close_result: CloseOutcome) -> Self {
        Self {
            log,
            open: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            outcome: Mutex::new(None),
            close_result,
            snapshot: Mutex::new(PolicySnapshot {
                version: None,
                skipped_rules: Vec::new(),
                rule_counts: RuleCounts::default(),
            }),
            selection: Mutex::new(SelectionView::new(false, Vec::new())),
            full_selection: Mutex::new(None),
        }
    }

    fn snapshot(&self) -> PolicySnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }

    fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn outcome(&self) -> Option<CloseOutcome> {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_full_selection(&self, status: adpi_core::selection::SelectionStatus) {
        *self
            .full_selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(status);
    }
}

impl DataPathStatus for FakeStatus {
    fn is_failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst) || self.outcome().is_some_and(CloseOutcome::is_failed)
    }

    fn is_open(&self) -> bool {
        self.open()
    }

    fn is_paused(&self) -> bool {
        self.paused()
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        self.outcome()
    }

    fn pause(&self) -> Result<(), String> {
        if self.is_failed() {
            return Err("the data path is fatally degraded".to_owned());
        }
        if !self.open() {
            return Err("the data path is stopped".to_owned());
        }
        self.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        if self.is_failed() {
            return Err("the data path is fatally degraded".to_owned());
        }
        if !self.open() {
            return Err("the data path is stopped".to_owned());
        }
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        if !self.open.swap(false, Ordering::SeqCst) {
            return CloseOutcome::AlreadyClosed;
        }
        self.log.push("adapter.close");
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.close_result);
        if self.close_result.is_failed() {
            self.failed.store(true, Ordering::SeqCst);
        }
        self.close_result
    }

    fn policy_snapshot(&self) -> PolicySnapshot {
        self.snapshot()
    }

    fn set_policy_snapshot_version(&self, version: Option<u64>) {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version = version;
    }

    fn replace_policy(
        &self,
        policy: adpi_win::RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), String> {
        let mut snapshot = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot.version = version;
        snapshot.skipped_rules = policy.skipped_rules;
        Ok(())
    }

    fn selection_status(&self) -> Option<SelectionView> {
        Some(
            self.selection
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn full_selection_status(&self) -> Option<adpi_core::selection::SelectionStatus> {
        self.full_selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_auto_switch(&self, enabled: bool) -> Result<(), String> {
        if self.is_failed() {
            return Err("the data path is fatally degraded".to_owned());
        }
        if !self.open() {
            return Err("the data path is stopped".to_owned());
        }
        self.selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .auto_switch = enabled;
        Ok(())
    }
}

/// Fake owner: closes the handle and joins a real worker before it returns.
#[derive(Debug)]
struct FakeOwner {
    log: Log,
    status: Arc<FakeStatus>,
    thread: Option<JoinHandle<()>>,
}

impl FakeOwner {
    fn new(log: Log, close_result: CloseOutcome) -> Self {
        let status = Arc::new(FakeStatus::new(log.clone(), close_result));
        log.push("spawn");
        let thread_status = Arc::clone(&status);
        let thread_log = log.clone();
        let thread = std::thread::Builder::new()
            .name("fake-packet-thread".to_owned())
            .spawn(move || {
                while thread_status.is_open() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                thread_log.push("thread.exit");
            })
            .expect("fake packet thread starts");
        Self {
            log,
            status,
            thread: Some(thread),
        }
    }

    fn status(&self) -> Arc<FakeStatus> {
        Arc::clone(&self.status)
    }
}

impl DataPathOwner for FakeOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        self.status.clone()
    }

    fn stop(&mut self) {
        self.status.close();
        self.log.push("owner.stop");
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.log.push("owner.joined");
    }
}

impl Drop for FakeOwner {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.stop();
        }
    }
}

fn attached_app(log: &Log, close_result: CloseOutcome) -> (Arc<ServiceApp>, Arc<FakeStatus>) {
    let owner = FakeOwner::new(log.clone(), close_result);
    let status = owner.status();
    let app = Arc::new(ServiceApp::new(None));
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    app.service_start().expect("service starts");
    (app, status)
}

fn status(app: &ServiceApp) -> serde_json::Value {
    App::status(app).expect("status succeeds")
}

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

#[test]
fn attached_status_reports_every_pipeline_field_truthfully() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    app.metrics().increment(SUCCESS_METRIC, 3);

    let status = status(app.as_ref());
    assert_eq!(status["windivert"], serde_json::json!("loaded"));
    assert_eq!(status["pipeline"], serde_json::json!("attached"));
    assert_eq!(
        status["applied"],
        serde_json::json!(false),
        "without a FileConfigStore there is no store version to apply"
    );
    assert_eq!(status["fatal"], serde_json::json!(false));
    assert_eq!(status["metrics"]["scope"], serde_json::json!("pipeline"));
    assert_eq!(
        status["metrics"]["driver_composition"],
        serde_json::json!(true)
    );
    assert_eq!(
        status["metrics"]["snapshot"]["success"],
        serde_json::json!(3)
    );
    assert!(control.open(), "the attached handle must still be open");

    let listed = dispatch(
        app.as_ref(),
        &request(4, Command::Domains(adpi_ipc::DomainCommand::List)),
    )
    .result
    .expect("domains list succeeds");
    assert_eq!(
        listed["applied"],
        serde_json::json!(false),
        "no store means there is nothing to apply"
    );

    app.service_stop().expect("service stops");
}

#[test]
fn auto_switch_is_gated_by_an_attached_selector_and_surfaces_in_status_and_doctor() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    *control
        .selection
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = SelectionView::new(
        false,
        vec![DomainSelectionView {
            domain: "example.com".to_owned(),
            ipv4: None,
            active_strategy: Some("tls_split".to_owned()),
            last_switch_reason: Some("sustained_advantage".to_owned()),
            name_source: None,
            switches: 2,
            probe_attempts: 3,
            probe_budget_remaining: 9,
            quarantined: vec![QuarantinedStrategyView {
                strategy: "tls_record_split".to_owned(),
                remaining_seconds: 40,
            }],
            last_probe_outcome: "failure".to_owned(),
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
    );

    let enabled = dispatch(
        app.as_ref(),
        &request(7, Command::AutoSwitch { enabled: true }),
    )
    .result
    .expect("auto-switch enable succeeds on an attached data path");
    assert_eq!(enabled["auto_switch"], serde_json::json!(true));
    assert_eq!(
        enabled["selection"]["domains"],
        serde_json::json!([]),
        "the confirmation summary deliberately omits the domain list"
    );
    assert_eq!(enabled["selection"]["total_domains"], serde_json::json!(1));
    assert_eq!(
        enabled["selection"]["truncated"],
        serde_json::json!(false),
        "omitting a list on purpose is not truncation"
    );
    assert_eq!(
        enabled["selection"]["details_omitted"],
        serde_json::json!(true),
        "the summary must say that details were omitted"
    );

    let snapshot = status(app.as_ref());
    assert_eq!(
        snapshot["selection"]["auto_switch"],
        serde_json::json!(true)
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["active_strategy"],
        serde_json::json!("tls_split")
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["last_switch_reason"],
        serde_json::json!("sustained_advantage")
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["switches"],
        serde_json::json!(2)
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["probe_attempts"],
        serde_json::json!(3)
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["probe_budget_remaining"],
        serde_json::json!(9)
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["quarantined"],
        serde_json::json!([{ "strategy": "tls_record_split", "remaining_seconds": 40 }])
    );
    assert_eq!(
        snapshot["selection"]["domains"][0]["last_probe_outcome"],
        serde_json::json!("failure")
    );

    let doctor = dispatch(app.as_ref(), &request(8, Command::Doctor))
        .result
        .expect("doctor succeeds");
    let report: adpi_win::doctor::DoctorReport =
        serde_json::from_value(doctor).expect("doctor shape");
    let selection = report.selection.expect("attached selector is reported");
    assert!(selection.auto_switch);
    assert_eq!(selection.domains[0].domain, "example.com");
    assert_eq!(
        selection.domains[0].active_strategy.as_deref(),
        Some("tls_split")
    );
    assert_eq!(
        selection.domains[0].last_switch_reason.as_deref(),
        Some("sustained_advantage")
    );
    assert_eq!(selection.domains[0].probe_attempts, 3);
    assert_eq!(selection.domains[0].probe_budget_remaining, 9);
    assert_eq!(
        selection.domains[0].quarantined[0].strategy,
        "tls_record_split"
    );
    assert_eq!(selection.domains[0].quarantined[0].remaining_seconds, 40);
    assert_eq!(selection.domains[0].last_probe_outcome, "failure");

    let disabled = dispatch(
        app.as_ref(),
        &request(9, Command::AutoSwitch { enabled: false }),
    )
    .result
    .expect("auto-switch disable succeeds");
    assert_eq!(disabled["auto_switch"], serde_json::json!(false));
    assert_eq!(
        status(app.as_ref())["selection"]["auto_switch"],
        serde_json::json!(false)
    );

    app.service_stop().expect("service stops");
}

#[test]
fn auto_switch_is_rejected_without_an_attached_data_path() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");
    let error = dispatch(&app, &request(10, Command::AutoSwitch { enabled: true }))
        .result
        .expect_err("there is no selector to enable");
    assert_eq!(error.code, "auto_switch_unavailable");
}

#[test]
fn without_a_data_path_status_never_claims_attachment_or_application() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");

    let status = status(&app);
    assert_eq!(status["windivert"], serde_json::json!("not_loaded"));
    assert_eq!(status["pipeline"], serde_json::json!("not_attached"));
    assert_eq!(status["applied"], serde_json::json!(false));
    assert_eq!(status["fatal"], serde_json::json!(false));
    assert_eq!(
        status["metrics"]["scope"],
        serde_json::json!("local_counters")
    );
    assert_eq!(
        status["metrics"]["driver_composition"],
        serde_json::json!(false)
    );
}

#[test]
fn scm_pause_and_resume_drive_the_data_path_and_status() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);

    app.service_pause().expect("SCM pause is applied");
    assert!(control.paused(), "the packet pipeline must be paused");
    let paused = status(app.as_ref());
    assert_eq!(paused["state"], serde_json::json!("paused"));
    assert_eq!(paused["paused"], serde_json::json!(true));
    assert_eq!(paused["pipeline"], serde_json::json!("attached"));

    app.service_resume().expect("SCM resume is applied");
    assert!(!control.paused(), "the packet pipeline must be resumed");
    let running = status(app.as_ref());
    assert_eq!(running["state"], serde_json::json!("running"));
    assert_eq!(running["paused"], serde_json::json!(false));

    app.service_stop().expect("service stops");
}

#[test]
fn ipc_pause_and_resume_also_reach_the_data_path() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);

    let paused = dispatch(app.as_ref(), &request(1, Command::Pause));
    assert!(paused.result.is_ok());
    assert!(control.paused());
    assert_eq!(
        paused.result.expect("pause response")["maintenance_scope"],
        serde_json::json!("local_state_only")
    );

    let resumed = dispatch(app.as_ref(), &request(2, Command::Resume));
    assert!(resumed.result.is_ok());
    assert!(!control.paused());

    app.service_stop().expect("service stops");
}

#[test]
fn stop_closes_the_handle_joins_the_packet_thread_and_reports_stopped() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);

    app.service_stop().expect("service stops");

    assert!(!control.open(), "stop must close the adapter handle");
    assert_eq!(control.outcome(), Some(CloseOutcome::Closed));
    let entries = log.snapshot();
    let close = log
        .index("adapter.close")
        .unwrap_or_else(|| panic!("missing adapter.close: {entries:?}"));
    let exit = log
        .index("thread.exit")
        .unwrap_or_else(|| panic!("missing thread.exit: {entries:?}"));
    let joined = log
        .index("owner.joined")
        .unwrap_or_else(|| panic!("missing owner.joined: {entries:?}"));
    assert!(
        close < exit && exit < joined,
        "expected adapter.close < thread.exit < owner.joined, got {entries:?}"
    );

    let status = status(app.as_ref());
    assert_eq!(status["state"], serde_json::json!("stopped"));
    assert_eq!(status["pipeline"], serde_json::json!("stopped"));
    assert_eq!(
        status["windivert"],
        serde_json::json!("released"),
        "stop released the loader after a normal close"
    );
    assert_eq!(status["applied"], serde_json::json!(false));
    assert_eq!(status["fatal"], serde_json::json!(false));
    assert_eq!(
        status["metrics"]["scope"],
        serde_json::json!("pipeline_stopped"),
        "stopped composition is not a live pipeline"
    );
    assert_eq!(
        status["metrics"]["driver_composition"],
        serde_json::json!(false)
    );
}

#[test]
fn a_fatal_close_is_surfaced_and_never_reports_a_normal_stop() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Failed);

    let error = app
        .service_stop()
        .expect_err("a failed close must not report a normal stop");
    match error {
        ServiceError::Control(message) => {
            assert!(
                message.contains("terminate"),
                "the failure must say the process has to terminate: {message}"
            );
        }
        other => panic!("unexpected service error: {other:?}"),
    }
    assert!(app.data_path_failed());
    assert!(!control.open());

    let status = status(app.as_ref());
    assert_eq!(status["state"], serde_json::json!("stopped"));
    assert_eq!(status["pipeline"], serde_json::json!("failed"));
    assert_eq!(status["applied"], serde_json::json!(false));
    assert_eq!(status["fatal"], serde_json::json!(true));
    assert_eq!(
        status["metrics"]["scope"],
        serde_json::json!("pipeline_failed"),
        "a failed composition must not look like a live pipeline"
    );
    assert_eq!(
        status["metrics"]["driver_composition"],
        serde_json::json!(false)
    );
}

#[test]
fn control_only_attachment_cannot_replace_an_owner_attached_data_path() {
    let log = Log::default();
    let owner = FakeOwner::new(log.clone(), CloseOutcome::Closed);
    let control = owner.status();
    let app = Arc::new(ServiceApp::new(None));
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    let replacement = FakeStatus::new(Log::default(), CloseOutcome::Closed);

    let error = app
        .attach_control_only(Arc::new(replacement))
        .expect_err("an owner-attached path cannot be replaced by a control-only one");
    assert_eq!(error, DataPathAttachError::OwnerAttached);
    assert!(control.open(), "the original owner must stay attached");
    assert!(!control.paused());

    app.service_start().expect("service starts");
    app.service_stop()
        .expect("service stops the original owner");
    assert!(
        log.index("owner.joined").is_some(),
        "the original packet owner must still be joined"
    );
}

#[test]
fn control_only_attachment_is_rejected_while_the_host_is_running() {
    let app = ServiceApp::new(None);
    app.service_start().expect("service starts");
    let replacement = FakeStatus::new(Log::default(), CloseOutcome::Closed);

    let error = app
        .attach_control_only(Arc::new(replacement))
        .expect_err("a running host cannot accept a control-only path");
    assert_eq!(error, DataPathAttachError::HostActive);

    let status = status(&app);
    assert_eq!(status["pipeline"], serde_json::json!("not_attached"));
    assert_eq!(status["applied"], serde_json::json!(false));
}

#[test]
fn owner_attachment_rejects_double_attach_and_an_active_host() {
    let log = Log::default();
    let app = Arc::new(ServiceApp::new(None));
    app.attach_owned_data_path(Box::new(FakeOwner::new(log.clone(), CloseOutcome::Closed)))
        .expect("first owner attaches");

    let second = FakeOwner::new(Log::default(), CloseOutcome::Closed);
    let error = app
        .attach_owned_data_path(Box::new(second))
        .expect_err("a second owner cannot replace the first");
    assert_eq!(error, DataPathAttachError::OwnerAttached);

    let running = ServiceApp::new(None);
    running.service_start().expect("service starts");
    let late = FakeOwner::new(Log::default(), CloseOutcome::Closed);
    let error = running
        .attach_owned_data_path(Box::new(late))
        .expect_err("a running host cannot accept an owner");
    assert_eq!(error, DataPathAttachError::HostActive);
}

#[test]
fn control_only_stop_is_fatal_and_blocks_reattach() {
    let app = ServiceApp::new(None);
    app.attach_control_only(Arc::new(FakeStatus::new(
        Log::default(),
        CloseOutcome::Closed,
    )))
    .expect("diagnostic control attaches");
    app.service_start().expect("service starts");

    let error = app
        .service_stop()
        .expect_err("control-only cannot join a packet thread");
    match error {
        ServiceError::Control(message) => assert!(message.contains("control-only"), "{message}"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(app.data_path_failed());
    assert!(app.service_start().is_err(), "fatal service cannot restart");

    let owner = FakeOwner::new(Log::default(), CloseOutcome::Closed);
    let error = app
        .attach_owned_data_path(Box::new(owner))
        .expect_err("a terminal failure must not be cleared by reattach");
    assert_eq!(error, DataPathAttachError::Terminal);
}

#[test]
fn control_only_is_non_live_and_replacement_closes_the_previous_one() {
    let app = ServiceApp::new(None);
    let first = Arc::new(FakeStatus::new(Log::default(), CloseOutcome::Closed));
    let first_status = Arc::clone(&first);
    app.attach_control_only(first_status)
        .expect("first diagnostic control attaches");

    let snapshot = status(&app);
    assert_eq!(snapshot["pipeline"], serde_json::json!("control_only"));
    assert_eq!(snapshot["windivert"], serde_json::json!("unknown"));
    assert_eq!(snapshot["applied"], serde_json::json!(false));

    let second = FakeStatus::new(Log::default(), CloseOutcome::Closed);
    app.attach_control_only(Arc::new(second))
        .expect("second diagnostic control replaces the first");
    assert_eq!(
        first.outcome(),
        Some(CloseOutcome::Closed),
        "the replaced diagnostic attachment must be closed"
    );

    app.service_start().expect("service starts");
    let snapshot = status(&app);
    assert_eq!(snapshot["pipeline"], serde_json::json!("control_only"));
    assert_eq!(snapshot["applied"], serde_json::json!(false));
}

#[test]
fn attached_probe_explains_that_live_probe_is_not_wired() {
    let log = Log::default();
    let (app, _control) = attached_app(&log, CloseOutcome::Closed);

    let failure = dispatch(
        app.as_ref(),
        &request(3, Command::Probe("example.com".to_owned())),
    )
    .result
    .expect_err("live probe is still unavailable");

    assert_eq!(failure.code, "probe_unavailable");
    assert!(
        failure.message.contains("attached"),
        "the message must say the pipeline can be attached: {}",
        failure.message
    );
    assert!(
        failure.message.contains("not wired"),
        "the message must say probe/apply is not wired: {}",
        failure.message
    );

    app.service_stop().expect("service stops");
}

const SERVICE_CONFIG: &str = "version = 1\n";

const STRATEGIES_CONFIG: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const INITIAL_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

const NEXT_DOMAINS_CONFIG: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

struct ConfigDir(PathBuf);

impl ConfigDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "adpi-service-datapath-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create config directory");
        Self(path)
    }

    fn sources(&self, name: &str, domains: &str) -> PathBuf {
        let directory = self.0.join(name);
        fs::create_dir_all(&directory).expect("create config source directory");
        fs::write(directory.join("service.toml"), SERVICE_CONFIG).expect("write service config");
        fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        fs::write(directory.join("strategies.toml"), STRATEGIES_CONFIG)
            .expect("write strategies config");
        directory
    }

    fn store(&self, domains: &str) -> Arc<FileConfigStore> {
        Arc::new(
            FileConfigStore::open(
                self.sources("active", domains),
                Arc::new(SystemClock::new()),
            )
            .expect("open config store"),
        )
    }
}

impl Drop for ConfigDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_apply_through_an_owner_attachment_reports_the_new_snapshot() {
    let directory = ConfigDir::new("apply");
    let log = Log::default();
    let owner = FakeOwner::new(log.clone(), CloseOutcome::Closed);
    let control = owner.status();
    let app = ServiceApp::new(None).with_config_store(directory.store(INITIAL_DOMAINS_CONFIG));
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    app.service_start().expect("service starts");

    let candidate = directory.sources("candidate", NEXT_DOMAINS_CONFIG);
    let response = dispatch(
        &app,
        &request(
            30,
            Command::Config(ConfigCommand::Apply(
                candidate.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
    .expect("config apply succeeds");

    assert_eq!(response["scope"], serde_json::json!("control_plane"));
    assert_eq!(response["pipeline_attached"], serde_json::json!(true));
    assert_eq!(response["applied"], serde_json::json!(true));
    assert_eq!(response["snapshot_version"], serde_json::json!(2));
    assert_eq!(control.snapshot().version, Some(2));

    let snapshot = status(&app);
    assert_eq!(snapshot["pipeline"], serde_json::json!("attached"));
    assert_eq!(snapshot["applied"], serde_json::json!(true));
    assert_eq!(snapshot["pipeline_version"], serde_json::json!(2));
    assert_eq!(snapshot["config"]["version"], serde_json::json!(2));

    app.service_stop().expect("service stops");
}

/// One observed selection row with live strategy counters.
fn selection_row(index: u32) -> adpi_core::selection::DomainSelection {
    use adpi_core::selection::{DomainSelection, DomainTraffic, ProbeOutcome, StrategySelection};
    use adpi_model::{DomainName, StrategyId};
    let mut traffic = DomainTraffic::default();
    match index {
        // Never measured: must stay JSON null.
        0 => {}
        // Measured zero: attributed with no bytes.
        1 => traffic.mark_attributed(),
        _ => {
            traffic.attribute_server(500 + usize::try_from(index).expect("fits"));
            traffic.mark_attributed();
        }
    }
    DomainSelection {
        domain: DomainName::parse(&format!("site{index}.example.com")).expect("domain"),
        ipv4: None,
        active_strategy: Some(StrategyId::new("split")),
        last_switch_reason: None,
        name_source: None,
        switches: 0,
        probe_attempts: 0,
        probe_budget_remaining: 12,
        quarantined: Vec::new(),
        last_probe_outcome: ProbeOutcome::None,
        would_switch: None,
        switch_hold_reason: None,
        switch_budget_remaining: 0,
        dwell_remaining_secs: 0,
        success_guard_active: false,
        sweep_backoff_remaining_secs: 0,
        strategies: vec![StrategySelection {
            strategy: StrategyId::new("split"),
            attempts: 1,
            successes: 1,
            success_ppm: Some(1_000_000),
            ttfb_micros: Some(100),
        }],
        strategies_truncated: false,
        traffic,
        traffic_losses: std::collections::BTreeMap::new(),
    }
}

#[test]
fn selection_export_returns_every_rule_domain_across_pages() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    for index in 0..31 {
        adpi_service::app::App::domains(
            app.as_ref(),
            &adpi_ipc::DomainCommand::Add(format!("site{index}.example.com")),
        )
        .expect("domain is added to the fake app");
    }
    control.set_full_selection(adpi_core::selection::SelectionStatus {
        auto_switch: true,
        now: Duration::ZERO,
        domains: (0..31).map(selection_row).collect(),
        traffic_losses: std::collections::BTreeMap::new(),
    });

    let mut offset = 0_u32;
    let mut seen = std::collections::BTreeSet::new();
    let mut pages = 0;
    loop {
        let response = dispatch(
            app.as_ref(),
            &request(
                1,
                Command::Domains(adpi_ipc::DomainCommand::ListSelection { offset, limit: 7 }),
            ),
        )
        .result
        .expect("selection export succeeds");
        let frame = serde_json::to_string(&response).expect("frame");
        assert!(
            frame.len() <= adpi_ipc::MAX_FRAME_SIZE,
            "one page fits the IPC frame"
        );
        let entries = response["entries"].as_array().expect("entries");
        assert!(!entries.is_empty(), "a page always advances");
        assert!(
            entries.len() <= 7,
            "the page never exceeds the requested limit"
        );
        for entry in entries {
            let identity = (
                entry["domain"].as_str().expect("domain").to_owned(),
                entry["ipv4"].as_str().map(str::to_owned),
            );
            if identity.0 == "site0.example.com" {
                assert!(
                    entry["traffic"].is_null(),
                    "no traffic is null, never a measured zero"
                );
            } else if identity.0 == "site1.example.com" {
                assert_eq!(
                    entry["traffic"]["attribution"],
                    serde_json::json!("attributed")
                );
                assert_eq!(
                    entry["traffic"]["server_bytes_after_hello"],
                    serde_json::json!(0),
                    "a measured zero stays a number"
                );
            }
            assert!(seen.insert(identity), "identity is unique across pages");
            assert_eq!(entry["configured"], serde_json::json!(true));
            assert_eq!(entry["observed"], serde_json::json!(true));
            assert!(
                entry["strategies"][0]["attempts"]
                    .as_u64()
                    .expect("attempts")
                    > 0
            );
        }
        match response["next_offset"].as_u64() {
            Some(next) => {
                assert!(next > u64::from(offset), "offsets strictly grow");
                offset = u32::try_from(next).expect("fits");
            }
            None => break,
        }
        pages += 1;
        assert!(pages < 32, "paging terminates");
    }
    assert_eq!(seen.len(), 31, "the union has every rule domain");
    assert_eq!(pages, 4, "31 rows at 7 per page need five pages");
}

#[test]
fn selection_export_pages_are_deterministic_and_a_shift_is_detectable() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    for index in 0..10 {
        adpi_service::app::App::domains(
            app.as_ref(),
            &adpi_ipc::DomainCommand::Add(format!("site{index}.example.com")),
        )
        .expect("domain is added");
    }
    control.set_full_selection(adpi_core::selection::SelectionStatus {
        auto_switch: true,
        now: Duration::ZERO,
        domains: (0..10).map(selection_row).collect(),
        traffic_losses: std::collections::BTreeMap::new(),
    });
    let page = |offset: u32| {
        dispatch(
            app.as_ref(),
            &request(
                1,
                Command::Domains(adpi_ipc::DomainCommand::ListSelection { offset, limit: 4 }),
            ),
        )
        .result
        .expect("page succeeds")
    };
    let first = page(0);
    assert_eq!(first, page(0), "the same request returns the same page");
    let entries = first["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 4);
    let domains: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["domain"].as_str())
        .collect();
    let mut sorted = domains.clone();
    sorted.sort_unstable();
    assert_eq!(
        domains, sorted,
        "the export order is deterministic and sorted"
    );
    let total = first["total"].as_u64().expect("total");
    assert_eq!(total, 10);

    // A new rule sorts before the second page window: offset paging shifts.
    adpi_service::app::App::domains(
        app.as_ref(),
        &adpi_ipc::DomainCommand::Add("aaa.example.com".to_owned()),
    )
    .expect("domain is added");
    let next = u32::try_from(first["next_offset"].as_u64().expect("next")).expect("fits");
    let second = page(next);
    assert_eq!(
        second["total"].as_u64().expect("total"),
        total + 1,
        "a shift is detectable through total, so the consumer can repeat the pass"
    );
}

#[test]
fn selection_export_keeps_wildcard_and_observed_ip_identities_apart() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    adpi_service::app::App::domains(
        app.as_ref(),
        &adpi_ipc::DomainCommand::Add("*.example.com".to_owned()),
    )
    .expect("wildcard pattern is stored");
    let mut host = selection_row(0);
    host.domain = adpi_model::DomainName::parse("sub.example.com").expect("host");
    let ip = std::net::Ipv4Addr::new(203, 0, 113, 7);
    let mut cidr = selection_row(1);
    cidr.domain = adpi_model::DomainName::parse(&format!("ip-{ip}")).expect("label");
    cidr.ipv4 = Some(ip);
    control.set_full_selection(adpi_core::selection::SelectionStatus {
        auto_switch: true,
        now: Duration::ZERO,
        domains: vec![host, cidr],
        traffic_losses: std::collections::BTreeMap::new(),
    });

    let response = dispatch(
        app.as_ref(),
        &request(
            1,
            Command::Domains(adpi_ipc::DomainCommand::ListSelection {
                offset: 0,
                limit: 64,
            }),
        ),
    )
    .result
    .expect("export succeeds");
    let entries = response["entries"].as_array().expect("entries");
    let domains: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["domain"].as_str())
        .collect();
    assert!(domains.contains(&"*.example.com"));
    assert!(domains.contains(&"sub.example.com"));
    assert!(domains.contains(&"ip-203.0.113.7"));
    assert!(
        !domains.contains(&"example.com"),
        "a wildcard rule never invents its apex as a host"
    );
    let pattern = entries
        .iter()
        .find(|entry| entry["domain"] == serde_json::json!("*.example.com"))
        .expect("pattern row");
    assert!(pattern["ipv4"].is_null());
    assert_eq!(pattern["configured"], serde_json::json!(true));
    assert_eq!(pattern["observed"], serde_json::json!(false));
    let observed = entries
        .iter()
        .find(|entry| entry["domain"] == serde_json::json!("ip-203.0.113.7"))
        .expect("observed IP row");
    assert_eq!(observed["ipv4"], serde_json::json!("203.0.113.7"));
    assert_eq!(observed["configured"], serde_json::json!(false));
    assert_eq!(observed["observed"], serde_json::json!(true));
}

#[test]
fn selection_payload_is_bounded_near_and_over_the_ipc_frame_limit() {
    let log = Log::default();
    let (app, control) = attached_app(&log, CloseOutcome::Closed);
    let long_suffix = "a".repeat(220);

    for (count, near_or_over) in [(250_usize, "near"), (900_usize, "over")] {
        let domains = (0..count)
            .map(|index| DomainSelectionView {
                domain: format!("{index:04}-{long_suffix}.example.com"),
                ipv4: None,
                active_strategy: Some("tls_split".to_owned()),
                last_switch_reason: Some("sustained_advantage".to_owned()),
                name_source: None,
                switches: 1,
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
                strategies: (0..8)
                    .map(|strategy_index| StrategySelectionView {
                        strategy: format!("strategy-{strategy_index}"),
                        attempts: 3,
                        successes: 2,
                        success_ppm: Some(666_666),
                        ttfb_micros: Some(12_345),
                    })
                    .collect(),
                strategies_truncated: true,
                traffic: None,
                traffic_losses: Vec::new(),
            })
            .collect::<Vec<_>>();
        *control
            .selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = SelectionView::new(true, domains);

        let status_value = dispatch(app.as_ref(), &request(20, Command::Status))
            .result
            .expect("status succeeds");
        let status_bytes = serde_json::to_vec(&status_value).expect("status serializes");
        assert!(
            status_bytes.len() < MAX_FRAME_SIZE,
            "{near_or_over} status is {} bytes",
            status_bytes.len()
        );
        assert_eq!(
            status_value["selection"]["total_domains"],
            serde_json::json!(count)
        );
        assert_eq!(
            status_value["selection"]["truncated"],
            serde_json::json!(true)
        );
        assert!(
            status_value["selection"]["domains"]
                .as_array()
                .expect("domains array")
                .len()
                < count
        );

        let doctor_value = dispatch(app.as_ref(), &request(21, Command::Doctor))
            .result
            .expect("doctor succeeds");
        let doctor_bytes = serde_json::to_vec(&doctor_value).expect("doctor serializes");
        assert!(
            doctor_bytes.len() < MAX_FRAME_SIZE,
            "{near_or_over} doctor is {} bytes",
            doctor_bytes.len()
        );
        let report: adpi_win::doctor::DoctorReport =
            serde_json::from_value(doctor_value).expect("doctor shape");
        let selection = report.selection.expect("selection is reported");
        assert_eq!(selection.total_domains, count);
        assert!(selection.truncated);
        assert!(selection.domains.len() < count);

        let confirmation = dispatch(
            app.as_ref(),
            &request(22, Command::AutoSwitch { enabled: true }),
        )
        .result
        .expect("auto-switch succeeds");
        assert_eq!(
            confirmation["selection"]["total_domains"],
            serde_json::json!(count)
        );
        assert_eq!(
            confirmation["selection"]["domains"],
            serde_json::json!([]),
            "the mutation confirmation must not echo the domain list"
        );
    }

    app.service_stop().expect("service stops");
}
