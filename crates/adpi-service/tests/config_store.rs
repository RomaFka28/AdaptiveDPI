//! File-backed configuration behaviour of the production `ServiceApp`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use adpi_config::{DirectoryLock, FileConfigStore, SystemClock, DOMAINS_FILE};
use adpi_ipc::{Command, ConfigCommand, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_service::app::{dispatch, SelectionView};
use adpi_service::{App, DataPathOwner, DataPathStatus, ServiceApp};
use adpi_win::doctor::{ConfigCheck, DoctorReport};
use adpi_win::{CloseOutcome, PolicySnapshot, RuleCounts};
use serde_json::{json, Value};

const SERVICE: &str = "version = 1\n";

const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const INITIAL_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "Discord.COM."
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.Example.COM."
action = "exclude"
"#;

const APPLIED_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "YouTube.COM."
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.Example.NET."
action = "exclude"
"#;

const SECOND_APPLIED_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "GitHub.COM."
action = "allow"
strategy_candidates = ["tls_split"]
"#;

const INVALID_DOMAINS: &str = "version = 1\n";

/// Service document whose only difference from the default is inbound
/// narrowing, which still changes the WinDivert filter text.
const NARROW_SERVICE: &str = r#"version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
narrow_inbound = true
ports = [80, 443]
"#;

/// Service document that turns UDP/QUIC capture on, which changes the
/// WinDivert filter the adapter builds when it opens.
const QUIC_SERVICE: &str = r#"version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = true
ports = [80, 443]

[quic]
enabled = true

[quic.fake]
fake_host = "www.google.com"
"#;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "adpi-service-config-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn sources(&self, name: &str, domains: &str) -> PathBuf {
        self.sources_with_strategies(name, domains, STRATEGIES)
    }

    fn sources_with_strategies(&self, name: &str, domains: &str, strategies: &str) -> PathBuf {
        let directory = self.0.join(name);
        fs::create_dir_all(&directory).expect("create configuration directory");
        fs::write(directory.join("service.toml"), SERVICE).expect("write service config");
        fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        fs::write(directory.join("strategies.toml"), strategies).expect("write strategies config");
        directory
    }

    fn sources_with_service(&self, name: &str, service: &str, domains: &str) -> PathBuf {
        let directory = self.0.join(name);
        fs::create_dir_all(&directory).expect("create configuration directory");
        fs::write(directory.join("service.toml"), service).expect("write service config");
        fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        fs::write(directory.join("strategies.toml"), STRATEGIES).expect("write strategies config");
        directory
    }

    fn store(&self, name: &str, domains: &str) -> Arc<FileConfigStore> {
        let directory = self.sources(name, domains);
        Arc::new(
            FileConfigStore::open(directory, Arc::new(SystemClock::new()))
                .expect("open valid configuration store"),
        )
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

/// Always-open control surface with a real, stateful policy snapshot.
struct OpenStatus {
    snapshot: Mutex<PolicySnapshot>,
    selection: Mutex<SelectionView>,
    apply_policy: bool,
    pause_on_replace: bool,
    paused: AtomicBool,
    replace_error: Option<String>,
    on_replace: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl OpenStatus {
    fn new() -> Self {
        Self::with_apply(true)
    }

    /// Models a packet thread blocked in recv: the swap is accepted but not
    /// installed yet, so the active snapshot stays on the old version.
    fn pending() -> Self {
        Self::with_apply(false)
    }

    /// Models a data path that rejects publication after the store advanced.
    fn failing(message: &str) -> Self {
        Self {
            replace_error: Some(message.to_owned()),
            ..Self::with_apply(true)
        }
    }

    /// Pauses the data path while the new snapshot is being installed.
    fn pausing_on_replace() -> Self {
        Self {
            pause_on_replace: true,
            ..Self::with_apply(true)
        }
    }

    fn with_apply(apply_policy: bool) -> Self {
        Self {
            snapshot: Mutex::new(PolicySnapshot {
                version: None,
                skipped_rules: Vec::new(),
                rule_counts: RuleCounts::default(),
            }),
            selection: Mutex::new(SelectionView::new(false, Vec::new())),
            apply_policy,
            pause_on_replace: false,
            paused: AtomicBool::new(false),
            replace_error: None,
            on_replace: Mutex::new(None),
        }
    }

    fn snapshot(&self) -> PolicySnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_on_replace(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .on_replace
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }
}

impl DataPathStatus for OpenStatus {
    fn selection_status(&self) -> Option<SelectionView> {
        Some(
            self.selection
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn set_auto_switch(&self, enabled: bool) -> Result<(), String> {
        self.selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .auto_switch = enabled;
        Ok(())
    }

    fn is_failed(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        true
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        None
    }

    fn pause(&self) -> Result<(), String> {
        self.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        CloseOutcome::Closed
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

    #[cfg(windows)]
    fn replace_policy(
        &self,
        policy: adpi_win::RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), String> {
        if let Some(message) = &self.replace_error {
            return Err(message.clone());
        }
        if !self.apply_policy {
            return Ok(());
        }
        {
            let mut snapshot = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
            snapshot.version = version;
            snapshot.skipped_rules = policy.skipped_rules;
        }
        if self.pause_on_replace {
            self.paused.store(true, Ordering::SeqCst);
        }
        // Call outside the snapshot lock: the hook exists to prove that the
        // service does not hold its data_path lock across replace_policy, and
        // it may re-enter status (which reads this snapshot).
        let guard = self
            .on_replace
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(hook) = guard.as_ref() {
            hook();
        }
        Ok(())
    }
}

/// Owner with no packet thread; version tests only need an attached snapshot.
struct OpenOwner {
    status: Arc<OpenStatus>,
}

impl OpenOwner {
    fn new() -> (Self, Arc<OpenStatus>) {
        Self::with_status(OpenStatus::new())
    }

    fn pending() -> (Self, Arc<OpenStatus>) {
        Self::with_status(OpenStatus::pending())
    }

    fn failing(message: &str) -> (Self, Arc<OpenStatus>) {
        Self::with_status(OpenStatus::failing(message))
    }

    fn pausing_on_replace() -> (Self, Arc<OpenStatus>) {
        Self::with_status(OpenStatus::pausing_on_replace())
    }

    fn with_status(status: OpenStatus) -> (Self, Arc<OpenStatus>) {
        let status = Arc::new(status);
        (
            Self {
                status: Arc::clone(&status),
            },
            status,
        )
    }
}

impl DataPathOwner for OpenOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        self.status.clone()
    }

    fn stop(&mut self) {}
}

#[derive(Clone, Copy)]
enum NonLiveKind {
    Failed,
    Stopped,
    Closing,
    Unknown,
}

impl NonLiveKind {
    fn label(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Stopped => "stopped",
            Self::Closing => "closing",
            Self::Unknown => "unknown",
        }
    }
}

struct NonLiveStatus {
    kind: NonLiveKind,
}

impl DataPathStatus for NonLiveStatus {
    fn is_failed(&self) -> bool {
        matches!(self.kind, NonLiveKind::Failed)
    }

    fn is_open(&self) -> bool {
        false
    }

    fn is_paused(&self) -> bool {
        false
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        match self.kind {
            NonLiveKind::Failed => Some(CloseOutcome::Failed),
            NonLiveKind::Stopped => Some(CloseOutcome::Closed),
            NonLiveKind::Closing | NonLiveKind::Unknown => None,
        }
    }

    fn pause(&self) -> Result<(), String> {
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        CloseOutcome::AlreadyClosed
    }

    fn is_closing(&self) -> bool {
        matches!(self.kind, NonLiveKind::Closing)
    }

    #[cfg(windows)]
    fn replace_policy(
        &self,
        _policy: adpi_win::RuntimePolicy,
        _version: Option<u64>,
    ) -> Result<(), String> {
        Err("a non-live pipeline must not receive a policy".to_owned())
    }
}

struct NonLiveOwner(NonLiveKind);

impl DataPathOwner for NonLiveOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(NonLiveStatus { kind: self.0 })
    }

    fn stop(&mut self) {}
}

struct WriteOnceVersionStatus {
    snapshot: Mutex<PolicySnapshot>,
    recorded: AtomicBool,
}

impl WriteOnceVersionStatus {
    fn new() -> Self {
        Self {
            snapshot: Mutex::new(PolicySnapshot {
                version: None,
                skipped_rules: Vec::new(),
                rule_counts: RuleCounts::default(),
            }),
            recorded: AtomicBool::new(false),
        }
    }
}

impl DataPathStatus for WriteOnceVersionStatus {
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

    fn policy_snapshot(&self) -> PolicySnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_policy_snapshot_version(&self, version: Option<u64>) {
        if version.is_some() && !self.recorded.swap(true, Ordering::SeqCst) {
            self.snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .version = version;
        }
    }

    #[cfg(windows)]
    fn replace_policy(
        &self,
        _policy: adpi_win::RuntimePolicy,
        _version: Option<u64>,
    ) -> Result<(), String> {
        Err("unexpected replacement in the write-once test".to_owned())
    }
}

struct WriteOnceOwner {
    status: Arc<WriteOnceVersionStatus>,
}

impl DataPathOwner for WriteOnceOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        self.status.clone()
    }

    fn stop(&mut self) {}
}

struct TransitionStatus {
    snapshot: Mutex<PolicySnapshot>,
    state: Mutex<Option<NonLiveKind>>,
    target: NonLiveKind,
}

impl TransitionStatus {
    fn new(target: NonLiveKind) -> Self {
        Self {
            snapshot: Mutex::new(PolicySnapshot {
                version: None,
                skipped_rules: Vec::new(),
                rule_counts: RuleCounts::default(),
            }),
            state: Mutex::new(None),
            target,
        }
    }
}

impl DataPathStatus for TransitionStatus {
    fn is_failed(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            Some(NonLiveKind::Failed)
        )
    }

    fn is_open(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    fn is_paused(&self) -> bool {
        false
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        match *self.state.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(NonLiveKind::Failed) => Some(CloseOutcome::Failed),
            Some(NonLiveKind::Stopped) => Some(CloseOutcome::Closed),
            _ => None,
        }
    }

    fn pause(&self) -> Result<(), String> {
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some(NonLiveKind::Stopped);
        CloseOutcome::Closed
    }

    fn is_closing(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            Some(NonLiveKind::Closing)
        )
    }

    fn policy_snapshot(&self) -> PolicySnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_policy_snapshot_version(&self, version: Option<u64>) {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version = version;
    }

    #[cfg(windows)]
    fn replace_policy(
        &self,
        policy: adpi_win::RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), String> {
        {
            let mut snapshot = self.snapshot.lock().unwrap_or_else(PoisonError::into_inner);
            snapshot.version = version;
            snapshot.skipped_rules = policy.skipped_rules;
        }
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.target);
        Ok(())
    }
}

struct TransitionOwner {
    target: NonLiveKind,
}

impl DataPathOwner for TransitionOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(TransitionStatus::new(self.target))
    }

    fn stop(&mut self) {}
}

/// Control surface that reports rules the active policy left direct.
struct SkippedStatus {
    skipped_rules: Vec<String>,
}

impl DataPathStatus for SkippedStatus {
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
        self.skipped_rules.clone()
    }
}

struct SkippedOwner {
    skipped_rules: Vec<String>,
}

impl DataPathOwner for SkippedOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(SkippedStatus {
            skipped_rules: self.skipped_rules.clone(),
        })
    }

    fn stop(&mut self) {}
}

fn apply(app: &ServiceApp, directory: &Path) -> Result<Value, adpi_ipc::ErrorPayload> {
    dispatch(
        app,
        &request(
            2,
            Command::Config(ConfigCommand::Apply(
                directory.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
}

#[cfg(windows)]
#[test]
fn lost_apply_reply_then_network_change_and_stop_preserve_one_version() {
    use adpi_config::ConfigBundle;
    use adpi_core::selection::{SelectionPolicy, SelectorController};
    use adpi_core::traits::{Controller, HandshakeOutcome};
    use adpi_model::{Decision, DomainName, FlowKey, Protocol};
    use adpi_win::service::{
        ControlEvent, Lifecycle, LifecycleDriver, NetworkEvent, NetworkEvents, RuntimeState,
        RuntimeStatus, StatusReporter,
    };
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    struct Reporter;
    impl StatusReporter for Reporter {
        fn report(&mut self, _: RuntimeStatus) -> Result<(), String> {
            Ok(())
        }
    }

    struct Control {
        app: ServiceApp,
        starts: usize,
        network_checks: usize,
        selector: Mutex<SelectorController>,
    }
    impl Lifecycle for Control {
        fn start(&mut self) -> Result<(), String> {
            self.starts += 1;
            self.app.service_start().map_err(|e| e.to_string())
        }
        fn stop(&mut self) -> Result<(), String> {
            self.app.service_stop().map_err(|e| e.to_string())
        }
        fn shutdown(&mut self) -> Result<(), String> {
            self.app.service_shutdown().map_err(|e| e.to_string())
        }
        fn pause(&mut self) -> Result<(), String> {
            self.app.service_pause().map_err(|e| e.to_string())
        }
        fn resume(&mut self) -> Result<(), String> {
            self.app.service_resume().map_err(|e| e.to_string())
        }
        fn check_network(&mut self, _: NetworkEvent) {
            self.network_checks += 1;
            self.selector.get_mut().unwrap().network_changed();
        }
    }

    let directory = TestDir::new("lost-apply");
    let store = directory.store("active", INITIAL_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner)).unwrap();
    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let bundle = ConfigBundle::load(&candidate).unwrap();
    let rule = &bundle.domains[0];
    let domain = DomainName::parse(&rule.pattern).unwrap();
    let strategy = &rule.strategy_candidates[0];
    let mut selector = SelectorController::new(
        SelectionPolicy::default(),
        BTreeMap::from([(domain.clone(), rule.strategy_candidates.clone())]),
    );
    selector.set_auto_switch(true);
    let flow = FlowKey::new(
        [192, 0, 2, 1].into(),
        [198, 51, 100, 1].into(),
        42000,
        443,
        Protocol::Tcp,
    );
    assert_eq!(
        selector.decide_at(&flow, Some(&domain), Duration::ZERO),
        Decision::Apply(strategy.clone())
    );
    let mut driver = LifecycleDriver::new(
        Reporter,
        Control {
            app,
            starts: 0,
            network_checks: 0,
            selector: Mutex::new(selector),
        },
    );
    driver.begin().unwrap();
    // Drop the reply at the transport boundary. Only persisted state can confirm the write.
    drop(dispatch(
        &driver.lifecycle().app,
        &request(
            2,
            Command::Config(ConfigCommand::Apply(
                candidate.to_string_lossy().into_owned(),
            )),
        ),
    ));
    assert_eq!(status.snapshot().version, Some(2));
    let events = NetworkEvents::default();
    let now = Instant::now();
    events.signal(NetworkEvent::NetworkChanged, now);
    driver.poll_network(&events, now + Duration::from_secs(2));
    assert_eq!(driver.lifecycle().network_checks, 1);
    driver.handle(ControlEvent::Stop).unwrap();
    events.signal(NetworkEvent::NetworkChanged, now + Duration::from_secs(3));
    driver.poll_network(&events, now + Duration::from_secs(5));
    driver.finish().unwrap();
    assert_eq!(driver.lifecycle().network_checks, 1);
    assert_eq!(driver.state(), RuntimeState::Stopped);
    assert_eq!(driver.lifecycle().starts, 1);
    let mut selector = driver.lifecycle().selector.lock().unwrap();
    selector.record_outcome(
        &flow,
        &domain,
        strategy,
        HandshakeOutcome::Timeout,
        Duration::ZERO,
        Duration::from_secs(5),
    );
    assert!(selector.pinned_strategy(&flow).is_none());
    assert!(selector.domain_state(&domain).is_none());
    let reopened =
        FileConfigStore::open(store.directory().to_owned(), Arc::new(SystemClock::new())).unwrap();
    assert_eq!(adpi_service::app::config_version(&reopened), 2);
}

#[test]
fn startup_store_omits_excluded_rules_from_the_domain_view() {
    let directory = TestDir::new("startup");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let listed = dispatch(&app, &request(1, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");

    assert_eq!(listed["domains"], json!(["discord.com"]));
    assert_eq!(listed["count"], json!(1));
    assert_eq!(listed["storage"], json!("config_store"));
    assert_eq!(listed["applied"], json!(false));
}

#[test]
fn valid_apply_increments_version_and_replaces_the_domain_view() {
    let directory = TestDir::new("valid-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", APPLIED_DOMAINS);

    let response = apply(&app, &candidate).expect("valid candidate applies");

    assert_eq!(
        response,
        json!({
            "scope": "control_plane",
            "pipeline_attached": false,
            "old_version": 1,
            "new_version": 2,
            "store_version": 2,
            "persisted_version": 2,
            "active_version": null,
            "restart_required": false,
            "state": "pending",
            "warnings": [],
            "applied": false,
        })
    );
    let listed = dispatch(&app, &request(3, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["youtube.com"]));
    assert_eq!(listed["count"], json!(1));
    let status = dispatch(&app, &request(4, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(2));
}

#[cfg(windows)]
#[test]
fn a_reordered_port_list_does_not_ask_for_a_restart() {
    let directory = TestDir::new("capture-port-order");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The filter builder sorts and deduplicates ports, so the same set in a
    // different order produces the same WinDivert string and no restart.
    let reordered = "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = false\nquic = false\nports = [443, 80]\n";
    let candidate = directory.sources_with_service("reordered", reordered, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the reordered candidate applies");

    assert_eq!(
        response["warnings"],
        json!([]),
        "the same port set in another order is not a capture change: {}",
        response["warnings"]
    );
}

#[cfg(windows)]
#[test]
fn changing_the_hosts_pin_section_asks_for_a_restart() {
    let directory = TestDir::new("dns-pin-restart");
    let store = directory.store("active", INITIAL_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The pin thread consumes the startup snapshot, so a live apply cannot
    // repoint it and the operator must be told to restart.
    let pinned = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\n"
    );
    let candidate = directory.sources_with_service("pinned", &pinned, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the pin section applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "the pin thread keeps the startup section until a restart: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn changing_only_the_pin_verification_asks_for_a_restart() {
    let directory = TestDir::new("dns-pin-verify");
    let service = format!(
    "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\nverify = true\n"
);
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The thread reads verify from the startup snapshot too, so turning the
    // certificate probe off (or on) must warn even when nothing else changes.
    let candidate_service = service.replace("verify = true", "verify = false");
    let candidate =
        directory.sources_with_service("candidate", &candidate_service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the verification switch applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "a verify-only change needs a restart: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn an_unchanged_hosts_pin_section_asks_for_nothing() {
    let directory = TestDir::new("dns-pin-noop");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources_with_service("same-pin", &service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("an unchanged pin section applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "nothing changed, so no restart is needed: {warnings:?}"
    );
}
#[cfg(windows)]
#[test]
fn changing_only_the_quic_fake_profile_does_not_ask_for_a_restart() {
    let directory = TestDir::new("capture-fake-profile");
    let store = directory.store("active", INITIAL_DOMAINS);
    let first = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    first
        .attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let enabled = directory.sources_with_service("enabled", QUIC_SERVICE, APPLIED_DOMAINS);
    apply(&first, &enabled).expect("enabling QUIC applies");

    // A restart reopens the adapter; afterwards only fake parameters change,
    // and those are hot-swapped without touching the filter.
    let restarted = ServiceApp::new(None).with_config_store(store);
    let (owner, _status) = OpenOwner::new();
    restarted
        .attach_owned_data_path(Box::new(owner))
        .expect("a restarted data path attaches");

    let other_ttl = QUIC_SERVICE.replace(
        "fake_host = \"www.google.com\"",
        "fake_host = \"www.google.com\"\nttl = 4",
    );
    let candidate = directory.sources_with_service("other-ttl", &other_ttl, SECOND_APPLIED_DOMAINS);
    let response = apply(&restarted, &candidate).expect("the fake profile change applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning["code"] == json!("capture.restart_required")),
        "fake Initial parameters are hot-swappable: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn a_rejected_attach_keeps_the_open_capture_signature() {
    let directory = TestDir::new("capture-rejected-attach");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let rejected = app.attach_control_only(Arc::new(OpenStatus::new()));
    assert!(
        rejected.is_err(),
        "a second attach while an owner is live must be rejected"
    );

    // The rejected attach must not clear the signature of the live adapter, so
    // the next capture change still warns.
    let candidate = directory.sources_with_service("quic", QUIC_SERVICE, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the QUIC candidate applies");
    assert!(
        response["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning["code"] == json!("capture.restart_required"))),
        "capture is still the pre-restart filter: {}",
        response["warnings"]
    );
}

#[cfg(windows)]
#[test]
fn a_capture_filter_change_warns_that_a_restart_is_required() {
    let directory = TestDir::new("capture-restart");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources_with_service("candidate", QUIC_SERVICE, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("candidate applies");

    assert_eq!(response["applied"], json!(true));
    let warnings = response["warnings"]
        .as_array()
        .expect("the apply response keeps a warnings array");
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("capture.restart_required")),
        "a filter change must not look fully applied: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|warning| warning["message"]
            .as_str()
            .is_some_and(|message| message.contains("restart"))),
        "the warning must tell the operator what to do: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn narrowing_inbound_warns_that_a_restart_is_required() {
    let directory = TestDir::new("capture-narrow");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources_with_service("narrow", NARROW_SERVICE, INITIAL_DOMAINS);
    let response = apply(&app, &candidate).expect("narrow candidate applies");

    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("capture.restart_required")),
        "inbound narrowing rebuilds the filter: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn a_strategy_only_change_does_not_ask_for_a_restart() {
    let directory = TestDir::new("capture-unchanged");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("candidate applies");

    assert_eq!(response["applied"], json!(true));
    assert_eq!(
        response["warnings"],
        json!([]),
        "unrelated changes must not ask for a restart"
    );
}

#[cfg(windows)]
#[test]
fn a_queue_capacity_change_warns_and_a_restart_clears_the_warning() {
    let directory = TestDir::new("capture-queue");
    let store = directory.store("active", INITIAL_DOMAINS);
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The WinDivert queue length is set when the adapter opens, exactly like
    // the filter, so a capacity change cannot take effect on apply either.
    // Everything else keeps the shipped defaults, so only the queue differs.
    let queue_service =
        "version = 1\n\n[queue]\ncapacity = 8192\nbatch_size = 64\nmax_wait_micros = 2000\n";
    let candidate = directory.sources_with_service("queue", queue_service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the queue change applies");
    assert!(
        response["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning["code"] == json!("capture.restart_required"))),
        "a queue length change is also baked into the open adapter: {}",
        response["warnings"]
    );

    // A restart builds fresh service state from the same store: the adapter
    // opens with the active configuration, so the same candidate is clean.
    let restarted = ServiceApp::new(None).with_config_store(store);
    let (owner, _status) = OpenOwner::new();
    restarted
        .attach_owned_data_path(Box::new(owner))
        .expect("a restarted data path attaches");
    let response = apply(&restarted, &candidate).expect("the same candidate applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning["code"] == json!("capture.restart_required")),
        "after the restart capture matches the configuration again: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn an_unrelated_change_keeps_warning_until_the_service_restarts() {
    let directory = TestDir::new("capture-restart-pending");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let enabled = directory.sources_with_service("enabled", QUIC_SERVICE, APPLIED_DOMAINS);
    let first = apply(&app, &enabled).expect("enabling QUIC applies");
    assert!(
        first["warnings"].as_array().is_some_and(|warnings| warnings
            .iter()
            .any(|warning| warning["code"] == json!("capture.restart_required"))),
        "the first filter change warns: {}",
        first["warnings"]
    );

    // The open filter is still TCP-only, so every later apply compares against
    // it: an unrelated domain change must keep warning until the restart.
    let later = directory.sources_with_service("later", QUIC_SERVICE, SECOND_APPLIED_DOMAINS);
    let second = apply(&app, &later).expect("the later candidate applies");
    assert!(
        second["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning["code"] == json!("capture.restart_required"))),
        "capture is still the old filter until the service restarts: {}",
        second["warnings"]
    );
}

#[cfg(windows)]
#[test]
fn config_apply_preserves_the_auto_switch_gate() {
    let directory = TestDir::new("auto-switch-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let enabled = dispatch(&app, &request(10, Command::AutoSwitch { enabled: true }))
        .result
        .expect("an attached data path accepts the gate");
    assert_eq!(enabled["auto_switch"], json!(true));

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    apply(&app, &candidate).expect("config apply succeeds");

    assert!(
        status
            .selection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .auto_switch,
        "config apply must not reset the explicit admin gate"
    );
    let snapshot = dispatch(&app, &request(11, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(snapshot["selection"]["auto_switch"], json!(true));
}

#[cfg(windows)]
#[test]
fn reapplying_an_identical_candidate_is_a_no_op_without_a_stale_publish() {
    let directory = TestDir::new("no-op-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let first = apply(&app, &candidate).expect("first apply succeeds");
    assert_eq!(first["new_version"], json!(2));
    assert_eq!(first["applied"], json!(true));

    let second = apply(&app, &candidate).expect("identical candidate is accepted");
    assert_eq!(second["old_version"], json!(2));
    assert_eq!(second["new_version"], json!(2));
    assert_eq!(second["store_version"], json!(2));
    assert_eq!(second["snapshot_version"], json!(2));
    assert_eq!(
        second["applied"],
        json!(true),
        "an unchanged store version is already installed, not stale"
    );
}

#[test]
fn invalid_apply_keeps_the_active_version_and_domain_view() {
    let directory = TestDir::new("invalid-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", INVALID_DOMAINS);

    let failure = apply(&app, &candidate).expect_err("invalid candidate is rejected");

    assert_eq!(failure.code, "invalid_config");
    let status = dispatch(&app, &request(5, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(1));
    let listed = dispatch(&app, &request(6, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["discord.com"]));
}

#[test]
fn file_backed_status_does_not_claim_traffic_is_applied() {
    let directory = TestDir::new("status");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    apply(&app, &candidate).expect("valid candidate applies");

    let status = dispatch(&app, &request(7, Command::Status))
        .result
        .expect("status succeeds");

    assert_eq!(status["pipeline"], json!("not_attached"));
    assert_eq!(status["windivert"], json!("not_loaded"));
    assert_eq!(status["applied"], json!(false));
    assert_eq!(
        status["config"],
        json!({
            "storage": "file",
            "version": 2,
            "persisted_version": 2,
            "active_version": null,
            "state": "pending",
            "restart_required": false,
            "failure": null,
        })
    );
}

#[cfg(windows)]
#[test]
fn config_apply_swaps_the_live_snapshot_and_reports_applied() {
    let directory = TestDir::new("snapshot-version");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let initial = dispatch(&app, &request(20, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        initial["applied"],
        json!(true),
        "the snapshot and the store are the same version"
    );
    assert_eq!(initial["pipeline_version"], json!(1));
    assert_eq!(initial["config"]["version"], json!(1));

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let applied = apply(&app, &candidate).expect("valid candidate applies");
    assert_eq!(
        applied,
        json!({
            "scope": "control_plane",
            "pipeline_attached": true,
            "old_version": 1,
            "new_version": 2,
            "warnings": [],
            "applied": true,
            "snapshot_version": 2,
            "store_version": 2,
            "persisted_version": 2,
            "active_version": 2,
            "restart_required": false,
            "state": "active",
        })
    );
    assert_eq!(status.snapshot().version, Some(2));

    let status_json = dispatch(&app, &request(21, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status_json["applied"],
        json!(true),
        "the packet thread accepted the new snapshot"
    );
    assert_eq!(status_json["pipeline_version"], json!(2));
    assert_eq!(status_json["config"]["version"], json!(2));

    let listed = dispatch(&app, &request(22, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["youtube.com"]));
    assert_eq!(listed["applied"], json!(true));
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("active policy snapshot"),
        "the reason must name the active policy snapshot: {listed}"
    );
}

#[cfg(windows)]
#[test]
fn config_apply_reports_applied_only_after_the_thread_installs_the_snapshot() {
    let directory = TestDir::new("pending-snapshot");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::pending();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    assert_eq!(status.snapshot().version, Some(1));

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let applied = apply(&app, &candidate).expect("the candidate is accepted and published");
    assert_eq!(
        applied,
        json!({
            "scope": "control_plane",
            "pipeline_attached": true,
            "old_version": 1,
            "new_version": 2,
            "warnings": [],
            "applied": false,
            "snapshot_version": 1,
            "store_version": 2,
            "persisted_version": 2,
            "active_version": 1,
            "restart_required": false,
            "state": "pending",
        }),
        "a published but not installed snapshot must not claim applied"
    );
    assert_eq!(
        status.snapshot().version,
        Some(1),
        "the fake still runs the old snapshot"
    );

    let status_json = App::status(&app).expect("status succeeds");
    assert_eq!(status_json["config"]["version"], json!(2));
    assert_eq!(status_json["pipeline_version"], json!(1));
    assert_eq!(status_json["applied"], json!(false));
}

#[cfg(windows)]
#[test]
fn config_apply_reports_not_applied_when_the_data_path_pauses_during_publication() {
    let directory = TestDir::new("pause-during-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::pausing_on_replace();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let applied = apply(&app, &candidate).expect("publication succeeds");
    assert!(status.is_paused(), "the fake paused during publication");
    assert_eq!(
        applied["applied"],
        json!(false),
        "a paused data path must not report applied for the same snapshot"
    );
    assert_eq!(applied["pipeline_attached"], json!(true));
    assert_eq!(applied["snapshot_version"], json!(2));
    assert_eq!(applied["store_version"], json!(2));

    let status_json = App::status(&app).expect("status succeeds");
    assert_eq!(status_json["pipeline_version"], json!(2));
    assert_eq!(
        status_json["applied"],
        json!(false),
        "status agrees that a paused pipeline did not apply traffic"
    );
}

#[cfg(windows)]
#[test]
fn invalid_runtime_policy_preserves_the_old_snapshot_and_version() {
    let directory = TestDir::new("invalid-policy");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    let before = status.snapshot();

    let unknown_strategy = r#"version = 1

[[strategies]]
id = "tls_disorder"
enabled = true
risk = "low"
cost = 10
"#;
    let candidate =
        directory.sources_with_strategies("candidate", APPLIED_DOMAINS, unknown_strategy);

    let failure = apply(&app, &candidate).expect_err("an unknown strategy is rejected");
    assert_eq!(failure.code, "invalid_config");
    assert_eq!(
        status.snapshot(),
        before,
        "the active policy snapshot must not change"
    );

    let status_json = dispatch(&app, &request(30, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status_json["config"]["version"], json!(1));
    assert_eq!(status_json["pipeline_version"], json!(1));
    assert_eq!(status_json["applied"], json!(true));

    let listed = dispatch(&app, &request(31, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["discord.com"]));
}

#[cfg(windows)]
#[test]
fn config_apply_does_not_hold_the_data_path_lock() {
    use std::sync::mpsc;
    use std::time::Duration;

    let directory = TestDir::new("lock-order");
    let app = Arc::new(
        ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS)),
    );
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let weak = Arc::downgrade(&app);
    status.set_on_replace(move || {
        let app = weak.upgrade().expect("service is alive during apply");
        let _ = App::status(app.as_ref()).expect("status during replace succeeds");
    });

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let (tx, rx) = mpsc::channel();
    let app_thread = Arc::clone(&app);
    std::thread::spawn(move || {
        let result = apply(&app_thread, &candidate);
        let _ = tx.send(result.is_ok());
    });
    let completed = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("config apply must not deadlock on the data_path lock");
    assert!(
        completed,
        "the candidate applies after a re-entrant status read"
    );
}

#[cfg(windows)]
#[test]
fn non_live_attached_pipeline_fails_config_apply_after_the_store_write() {
    for kind in [
        NonLiveKind::Failed,
        NonLiveKind::Stopped,
        NonLiveKind::Closing,
        NonLiveKind::Unknown,
    ] {
        let label = kind.label();
        let directory = TestDir::new(&format!("non-live-{label}"));
        let app =
            ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
        app.attach_owned_data_path(Box::new(NonLiveOwner(kind)))
            .expect("data path attaches");

        let candidate = directory.sources("candidate", APPLIED_DOMAINS);
        let failure = apply(&app, &candidate)
            .expect_err("a non-live attached pipeline must not look like success");
        assert_eq!(failure.code, "policy_apply_failed");
        assert!(
            failure.message.contains(label),
            "the error must name the {label} pipeline: {}",
            failure.message
        );
        assert!(
            failure.message.contains("advanced to version 2"),
            "the error must say the store advanced: {}",
            failure.message
        );

        let listed = dispatch(&app, &request(50, Command::Domains(DomainCommand::List)))
            .result
            .expect("domains list succeeds");
        assert_eq!(listed["domains"], json!(["youtube.com"]));
        let status_json = App::status(&app).expect("status succeeds");
        assert_eq!(status_json["pipeline"], json!(label));
        assert_eq!(status_json["config"]["version"], json!(2));
        assert_eq!(status_json["config"]["state"], json!("failed"));
        assert_eq!(status_json["applied"], json!(false));
    }
}

#[cfg(windows)]
#[test]
fn control_only_config_apply_keeps_the_control_plane_result() {
    let directory = TestDir::new("control-only-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    app.attach_control_only(Arc::new(OpenStatus::new()))
        .expect("diagnostic control attaches");

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("control-only apply succeeds");
    assert_eq!(response["scope"], json!("control_plane"));
    assert_eq!(response["pipeline_attached"], json!(false));
    assert_eq!(response["applied"], json!(false));
    assert_eq!(response["store_version"], json!(2));

    let status_json = App::status(&app).expect("status succeeds");
    assert_eq!(status_json["pipeline"], json!("control_only"));
    assert_eq!(status_json["config"]["version"], json!(2));
    assert_eq!(status_json["applied"], json!(false));
}

#[cfg(windows)]
#[test]
fn service_fallback_version_only_moves_when_the_control_accepts_it() {
    let directory = TestDir::new("write-once-version");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let status = Arc::new(WriteOnceVersionStatus::new());
    app.attach_owned_data_path_with_version(
        Box::new(WriteOnceOwner {
            status: Arc::clone(&status),
        }),
        Some(7),
    )
    .expect("data path attaches with the bundle version");

    assert_eq!(status.policy_snapshot().version, Some(7));
    assert!(
        !app.record_policy_snapshot_version(Some(1)),
        "the control rejects the older version"
    );
    assert!(
        !app.record_policy_snapshot_version(None),
        "the control rejects erasing the recorded version"
    );

    let status_json = App::status(&app).expect("status succeeds");
    assert_eq!(
        status_json["pipeline_version"],
        json!(7),
        "the service fallback must not move to a rejected version"
    );
    assert_eq!(status_json["config"]["version"], json!(1));
    assert_eq!(status_json["applied"], json!(false));
}

#[cfg(windows)]
#[test]
fn pipeline_transition_during_publication_fails_config_apply() {
    for kind in [
        NonLiveKind::Failed,
        NonLiveKind::Stopped,
        NonLiveKind::Closing,
        NonLiveKind::Unknown,
    ] {
        let label = kind.label();
        let directory = TestDir::new(&format!("transition-{label}"));
        let app =
            ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
        app.attach_owned_data_path(Box::new(TransitionOwner { target: kind }))
            .expect("data path attaches live");

        let candidate = directory.sources("candidate", APPLIED_DOMAINS);
        let failure = apply(&app, &candidate)
            .expect_err("a transition away from attached must not look successful");
        assert_eq!(failure.code, "policy_apply_failed");
        assert!(
            failure.message.contains("transitioned to"),
            "the error must describe the transition: {}",
            failure.message
        );
        assert!(
            failure.message.contains(label),
            "the error must name the final {label} state: {}",
            failure.message
        );
        assert!(
            failure
                .message
                .contains("live publication of saved version 2 was not confirmed"),
            "the error must identify the saved version and missing acknowledgment: {}",
            failure.message
        );

        let listed = dispatch(&app, &request(60, Command::Domains(DomainCommand::List)))
            .result
            .expect("domains list succeeds");
        assert_eq!(listed["domains"], json!(["youtube.com"]));
        let status_json = App::status(&app).expect("status succeeds");
        assert_eq!(status_json["pipeline"], json!(label));
        assert_eq!(status_json["config"]["version"], json!(2));
        assert_eq!(status_json["applied"], json!(false));
    }
}

#[cfg(windows)]
#[test]
fn policy_publish_failure_keeps_store_advanced_and_refreshes_domains() {
    let directory = TestDir::new("publish-failure");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, status) = OpenOwner::failing("simulated publish failure");
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");
    assert_eq!(status.snapshot().version, Some(1));

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let failure = apply(&app, &candidate).expect_err("the data path rejects publication");

    assert_eq!(failure.code, "policy_apply_failed");
    assert!(
        failure.message.contains("advanced to version 2"),
        "the error must say the store advanced: {}",
        failure.message
    );
    assert!(
        failure
            .message
            .contains("live publication was not confirmed"),
        "the error must describe what the service could confirm: {}",
        failure.message
    );

    // The store advanced, so the control-plane domain view must show the new
    // candidate even though the pipeline rejected publication.
    let listed = dispatch(&app, &request(40, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["youtube.com"]));
    assert_eq!(listed["applied"], json!(false));

    let status_json = App::status(&app).expect("status succeeds");
    assert_eq!(status_json["config"]["version"], json!(2));
    assert_eq!(status_json["config"]["state"], json!("failed"));
    assert_eq!(status_json["config"]["active_version"], json!(1));
    assert_eq!(status_json["pipeline_version"], json!(1));
    assert_eq!(status_json["applied"], json!(false));
    assert_eq!(status.snapshot().version, Some(1));
}

#[cfg(windows)]
#[test]
fn concurrent_apply_gate_blocks_a_newer_store_write_while_publication_is_in_flight() {
    use std::sync::atomic::AtomicBool;
    use std::sync::{mpsc, Barrier};
    use std::time::Duration;

    let directory = TestDir::new("apply-gate");
    let app = Arc::new(
        ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS)),
    );
    let (owner, status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let first = Arc::new(AtomicBool::new(true));
    {
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        let first = Arc::clone(&first);
        status.set_on_replace(move || {
            if first.swap(false, Ordering::SeqCst) {
                entered.wait();
                release.wait();
            }
        });
    }

    let first_candidate = directory.sources("first", APPLIED_DOMAINS);
    let second_candidate = directory.sources("second", SECOND_APPLIED_DOMAINS);

    let (first_tx, first_rx) = mpsc::channel();
    let first_app = Arc::clone(&app);
    std::thread::spawn(move || {
        let _ = first_tx.send(apply(&first_app, &first_candidate));
    });
    entered.wait();

    let (second_tx, second_rx) = mpsc::channel();
    let second_app = Arc::clone(&app);
    std::thread::spawn(move || {
        let _ = second_tx.send(apply(&second_app, &second_candidate));
    });
    assert!(
        second_rx.recv_timeout(Duration::from_millis(500)).is_err(),
        "the second apply must not store a newer version while the first publication is in flight"
    );
    let gated = App::status(app.as_ref()).expect("status succeeds");
    assert_eq!(
        gated["config"]["version"],
        json!(2),
        "the second candidate must not reach store.apply while the gate is held"
    );

    release.wait();
    let first_response = first_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("first apply completes")
        .expect("first apply succeeds");
    let second_response = second_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("second apply completes")
        .expect("second apply succeeds");

    assert_eq!(first_response["new_version"], json!(2));
    assert_eq!(first_response["snapshot_version"], json!(2));
    assert_eq!(first_response["store_version"], json!(2));
    assert_eq!(first_response["applied"], json!(true));
    assert_eq!(second_response["new_version"], json!(3));
    assert_eq!(second_response["snapshot_version"], json!(3));
    assert_eq!(second_response["store_version"], json!(3));
    assert_eq!(second_response["applied"], json!(true));

    let status_json = App::status(app.as_ref()).expect("status succeeds");
    assert_eq!(status_json["config"]["version"], json!(3));
    assert_eq!(status_json["pipeline_version"], json!(3));
    assert_eq!(status_json["applied"], json!(true));

    let listed = dispatch(
        app.as_ref(),
        &request(41, Command::Domains(DomainCommand::List)),
    )
    .result
    .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["github.com"]));
}

#[cfg(windows)]
#[test]
fn concurrent_applies_bind_each_response_to_its_own_installed_snapshot() {
    use std::sync::mpsc;
    use std::sync::Barrier;
    use std::time::Duration;

    let directory = TestDir::new("apply-concurrent");
    let app = Arc::new(
        ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS)),
    );
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let first_candidate = directory.sources("first", APPLIED_DOMAINS);
    let second_candidate = directory.sources("second", SECOND_APPLIED_DOMAINS);
    let barrier = Arc::new(Barrier::new(3));
    let (tx, rx) = mpsc::channel();

    for (label, candidate) in [(0u8, first_candidate), (1u8, second_candidate)] {
        let app = Arc::clone(&app);
        let barrier = Arc::clone(&barrier);
        let tx = tx.clone();
        std::thread::spawn(move || {
            barrier.wait();
            let response = apply(&app, &candidate);
            let _ = tx.send((label, response));
        });
    }
    drop(tx);
    barrier.wait();

    let mut responses = Vec::new();
    for _ in 0..2 {
        responses.push(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("both applies complete"),
        );
    }

    let mut versions = Vec::new();
    for (label, response) in responses {
        let response = response.expect("concurrent apply succeeds");
        let new_version = response["new_version"].as_u64().expect("new version");
        assert_eq!(
            response["snapshot_version"],
            json!(new_version),
            "response must report this request's installed snapshot"
        );
        assert_eq!(
            response["store_version"],
            json!(new_version),
            "store version must be the current store version for this request"
        );
        assert_eq!(response["applied"], json!(true));
        versions.push((label, new_version));
    }
    versions.sort_by_key(|(_, version)| *version);
    assert_eq!(versions[0].1, 2);
    assert_eq!(versions[1].1, 3);

    let newest_label = versions[1].0;
    let expected_domain = if newest_label == 0 {
        "youtube.com"
    } else {
        "github.com"
    };
    let status_json = App::status(app.as_ref()).expect("status succeeds");
    assert_eq!(status_json["config"]["version"], json!(3));
    assert_eq!(status_json["pipeline_version"], json!(3));
    assert_eq!(status_json["applied"], json!(true));
    let listed = dispatch(
        app.as_ref(),
        &request(42, Command::Domains(DomainCommand::List)),
    )
    .result
    .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!([expected_domain]));
}

#[cfg(windows)]
#[test]
fn concurrent_status_and_apply_never_mix_pipeline_fields() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let directory = TestDir::new("concurrent-status");
    let app = Arc::new(
        ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS)),
    );
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let skipped_domains = r#"version = 1

[[rules]]
pattern = "api.example.com"
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["api.example.com"]
"#;
    let skipped = directory.sources("skipped", skipped_domains);
    let applied = directory.sources("applied", APPLIED_DOMAINS);

    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let app = Arc::clone(&app);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let status = App::status(app.as_ref()).expect("status succeeds");
                match status["pipeline_version"].as_u64() {
                    Some(1) => assert_eq!(status["skipped_rules"], json!([])),
                    Some(2) => assert_eq!(
                        status["skipped_rules"]
                            .as_array()
                            .expect("skipped rules")
                            .len(),
                        1,
                        "version 2 always carries its skipped rule: {status}"
                    ),
                    Some(3) => assert_eq!(status["skipped_rules"], json!([])),
                    other => panic!("unexpected pipeline version: {other:?}"),
                }
            }
        })
    };

    apply(&app, &skipped).expect("skipped candidate applies");
    apply(&app, &applied).expect("clean candidate applies");
    stop.store(true, Ordering::SeqCst);
    reader.join().expect("status reader joins");

    let status = App::status(app.as_ref()).expect("status succeeds");
    assert_eq!(status["pipeline_version"], json!(3));
    assert_eq!(status["skipped_rules"], json!([]));
    assert_eq!(status["applied"], json!(true));
}

#[test]
fn skipped_rules_are_visible_and_mark_the_snapshot_partial() {
    let directory = TestDir::new("skipped-rules");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let skipped =
        "api.example.com: the allowed domain is removed by the rule exclusions; it stays direct";
    app.attach_owned_data_path(Box::new(SkippedOwner {
        skipped_rules: vec![skipped.to_owned()],
    }))
    .expect("data path attaches");

    let status = dispatch(&app, &request(23, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status["applied"],
        json!(false),
        "a snapshot with skipped rules is not fully applied"
    );
    assert_eq!(status["pipeline_version"], json!(1));
    assert_eq!(status["skipped_rules"], json!([skipped]));

    let listed = dispatch(&app, &request(24, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["applied"], json!(false));
    assert_eq!(listed["skipped_rules"], json!([skipped]));
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("stay direct"),
        "the reason must say some rules stay direct: {listed}"
    );
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("exclusions"),
        "the reason must name the skipped rule: {listed}"
    );
}

#[test]
fn explicit_snapshot_version_drives_applied_and_can_be_replaced() {
    let directory = TestDir::new("explicit-version");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path_with_version(Box::new(owner), Some(7))
        .expect("data path attaches with the bundle version");

    let status = dispatch(&app, &request(25, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["pipeline_version"], json!(7));
    assert_eq!(
        status["applied"],
        json!(false),
        "snapshot version 7 does not match store version 1"
    );

    assert!(app.record_policy_snapshot_version(Some(1)));
    let status = dispatch(&app, &request(26, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["pipeline_version"], json!(1));
    assert_eq!(status["applied"], json!(true));
}

#[test]
fn maintenance_mode_reports_applied_false() {
    let directory = TestDir::new("maintenance");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    app.attach_owned_data_path(Box::new(SkippedOwner {
        skipped_rules: vec!["*.example.com".to_owned()],
    }))
    .expect("data path attaches");
    app.service_start().expect("service starts");
    app.service_pause().expect("maintenance starts");

    let status = dispatch(&app, &request(27, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["paused"], json!(true));
    assert_eq!(
        status["applied"],
        json!(false),
        "maintenance direct mode must not claim the policy is applied"
    );

    let listed = dispatch(&app, &request(28, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["applied"], json!(false));
    let reason = listed["reason"].as_str().expect("reason");
    assert!(
        reason.contains("maintenance"),
        "the reason must name maintenance mode: {listed}"
    );
    assert!(
        reason.contains(". Skipped rules: *.example.com"),
        "the skipped-rule suffix must be separated from the paused reason: {listed}"
    );

    app.service_resume().expect("maintenance ends");
    let status = dispatch(&app, &request(29, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status["applied"],
        json!(false),
        "the skipped rule still keeps the snapshot partial after resume"
    );
}

#[test]
fn config_apply_locks_store_before_reading_sources() {
    let directory = TestDir::new("apply-lock-before-read");
    let store = directory.store("active", INITIAL_DOMAINS);
    let source = store.directory().to_path_buf();
    let app = ServiceApp::new(None).with_config_store(store);
    let writer = DirectoryLock::acquire(&source).expect("acquire source lock");
    fs::write(source.join(DOMAINS_FILE), "invalid TOML[").unwrap();
    let failure = apply(&app, &source).expect_err("store lock must prevent source reads");
    assert_eq!(failure.code, "config_locked");

    fs::write(source.join(DOMAINS_FILE), APPLIED_DOMAINS).unwrap();
    drop(writer);
    let response = apply(&app, &source).expect("apply succeeds after writer releases the lock");
    assert_eq!(response["store_version"], json!(2));
}

#[test]
fn config_apply_uses_external_sources_without_locking_them() {
    let directory = TestDir::new("apply-external-sources");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let source = directory.sources("candidate", APPLIED_DOMAINS);
    let _source_lock = DirectoryLock::acquire(&source).expect("acquire external source lock");
    let response = apply(&app, &source).expect("only the store directory needs a write lock");
    assert_eq!(response["store_version"], json!(2));
}

#[test]
fn config_apply_rejects_a_non_directory_path() {
    let directory = TestDir::new("non-directory");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let file = directory.0.join("candidate.toml");
    fs::write(&file, SERVICE).expect("write non-directory candidate");

    let failure = apply(&app, &file).expect_err("file path is rejected");

    assert_eq!(failure.code, "invalid_config");
    let lower = failure.message.to_ascii_lowercase();
    assert!(
        lower.contains("reparse point") || lower.contains("regular directory"),
        "{}",
        failure.message
    );
    assert!(!failure
        .message
        .contains(&file.to_string_lossy().to_string()));
}

#[test]
fn missing_config_directory_is_unreadable_without_leaking_its_path() {
    let directory = TestDir::new("missing-directory");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let missing = directory.0.join("missing");

    let failure = apply(&app, &missing).expect_err("missing directory is rejected");

    assert_eq!(failure.code, "config_unreadable");
    assert!(!failure
        .message
        .contains(&missing.to_string_lossy().to_string()));
    let status = dispatch(&app, &request(13, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(1));
}

#[test]
#[cfg(windows)]
fn config_apply_rejects_a_reparse_point_directory() {
    let directory = TestDir::new("reparse-point");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let target = directory.sources("target", APPLIED_DOMAINS);
    let junction = directory.0.join("junction");
    let output = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .expect("create directory junction");
    assert!(
        output.status.success(),
        "mklink failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let failure = apply(&app, &junction).expect_err("reparse point is rejected");
    fs::remove_dir(&junction).expect("remove directory junction");

    assert_eq!(failure.code, "invalid_config");
    let lower = failure.message.to_ascii_lowercase();
    assert!(
        lower.contains("reparse point") || lower.contains("regular directory"),
        "{}",
        failure.message
    );
    assert!(!failure
        .message
        .contains(&junction.to_string_lossy().to_string()));
}

#[test]
fn config_store_rejects_in_memory_domain_mutations() {
    let directory = TestDir::new("authoritative-domains");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    for command in [
        DomainCommand::Add("added.example.com".to_owned()),
        DomainCommand::Remove("discord.com".to_owned()),
    ] {
        let failure = dispatch(&app, &request(9, Command::Domains(command)))
            .result
            .expect_err("store-backed domain mutation is rejected");
        assert_eq!(failure.code, "config_store_authoritative");
        assert!(failure
            .message
            .to_ascii_lowercase()
            .contains("config apply"));
    }

    let listed = dispatch(&app, &request(10, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["discord.com"]));
}

#[test]
fn memory_only_domain_mutations_remain_available_without_a_store() {
    let app = ServiceApp::new(None);

    let added = dispatch(
        &app,
        &request(
            11,
            Command::Domains(DomainCommand::Add("Example.COM.".to_owned())),
        ),
    )
    .result
    .expect("in-memory add succeeds");
    assert_eq!(added["domains"], json!(["example.com"]));
    assert_eq!(added["storage"], json!("memory_only"));
    assert_eq!(added["applied"], json!(false));

    let removed = dispatch(
        &app,
        &request(
            12,
            Command::Domains(DomainCommand::Remove("example.com".to_owned())),
        ),
    )
    .result
    .expect("in-memory remove succeeds");
    assert_eq!(removed["domains"], json!([]));
    assert_eq!(removed["count"], json!(0));
    assert_eq!(removed["storage"], json!("memory_only"));
}

#[test]
fn doctor_reports_a_connected_config_store_as_valid() {
    let directory = TestDir::new("doctor");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let doctor = dispatch(&app, &request(8, Command::Doctor))
        .result
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(doctor).expect("doctor report shape");

    assert_eq!(report.config, ConfigCheck::Valid);
}

#[cfg(windows)]
#[test]
fn enabling_voice_asks_for_a_restart_because_it_widens_capture() {
    let directory = TestDir::new("capture-voice");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let voice_service = "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = true\nquic = false\nports = [80, 443]\n\n[voice]\nenabled = true\n\n[voice.fake]\nttl = 3\nrepeats = 6\n";
    let candidate = directory.sources_with_service("voice", voice_service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("the voice candidate applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| { warning["code"] == json!("capture.restart_required") }),
        "enabling voice changes the WinDivert filter: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn changing_auto_discovery_asks_for_a_restart() {
    let directory = TestDir::new("dns-pin-auto");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\nauto = false\nverify = true\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate_service = service.replace("auto = false", "auto = true");
    let candidate =
        directory.sources_with_service("candidate", &candidate_service, INITIAL_DOMAINS);
    let response = apply(&app, &candidate).expect("the auto switch applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "the pin thread expands auto from the startup snapshot: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn changing_allowlist_domains_with_auto_asks_for_a_restart() {
    let directory = TestDir::new("dns-pin-auto-domains");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nauto = true\nrefresh_seconds = 600\nverify = true\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The pipeline applies new domains live, but the pin thread expanded its
    // list from the startup snapshot: the operator must be told to restart.
    let candidate = directory.sources_with_service("candidate", &service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("new domains apply");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "auto expansion changes with the domains: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn a_domain_change_that_keeps_the_expansion_does_not_warn() {
    let directory = TestDir::new("dns-pin-auto-stable");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\nauto = true\nverify = true\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // A wildcard rule cannot enter a pin, so the expansion is unchanged even
    // though the pipeline gets a new rule.
    let wildcard_added = format!(
        "{INITIAL_DOMAINS}\n[[rules]]\npattern = \"*.new.example\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n"
    );
    let candidate = directory.sources_with_service("candidate", &service, &wildcard_added);
    let response = apply(&app, &candidate).expect("the wildcard rule applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "the pin expansion did not change: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn an_excluded_exact_domain_losing_its_pin_warns() {
    let directory = TestDir::new("dns-pin-auto-exclude");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nrefresh_seconds = 600\nauto = true\nverify = true\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    // The candidate drops the exact Discord allow rule entirely, so the
    // expanded list loses a name and the operator must restart.
    let excluding = "version = 1\n\n[[rules]]\npattern = \"*.new.example\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    let candidate = directory.sources_with_service("candidate", &service, excluding);
    let response = apply(&app, &candidate).expect("the exclude rule applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "the expansion lost a name: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn a_disabled_pin_section_ignores_domain_changes() {
    let directory = TestDir::new("dns-pin-auto-disabled");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = false\nauto = true\nrefresh_seconds = 600\nverify = true\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate = directory.sources_with_service("candidate", &service, APPLIED_DOMAINS);
    let response = apply(&app, &candidate).expect("new domains apply");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "a disabled pin section applies nothing: {warnings:?}"
    );
}

#[cfg(windows)]
#[test]
fn changing_only_static_mappings_asks_for_a_restart() {
    let directory = TestDir::new("dns-pin-static");
    let service = format!(
        "{SERVICE}\n[dns_pin]\nenabled = true\nhosts = [\"yt3.ggpht.com\"]\nstatic_hosts = {{ \"proxy.example\" = \"192.0.2.50\" }}\n"
    );
    let active = directory.sources_with_service("active", &service, INITIAL_DOMAINS);
    let store = Arc::new(
        FileConfigStore::open(active, Arc::new(SystemClock::new()))
            .expect("open valid configuration store"),
    );
    let app = ServiceApp::new(None).with_config_store(Arc::clone(&store));
    let (owner, _status) = OpenOwner::new();
    app.attach_owned_data_path(Box::new(owner))
        .expect("data path attaches");

    let candidate_service = service.replace("192.0.2.50", "192.0.2.51");
    let candidate =
        directory.sources_with_service("candidate", &candidate_service, INITIAL_DOMAINS);
    let response = apply(&app, &candidate).expect("the static mapping change applies");
    let warnings = response["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == json!("dns_pin.restart_required")),
        "a static mapping change needs a restart: {warnings:?}"
    );
}
