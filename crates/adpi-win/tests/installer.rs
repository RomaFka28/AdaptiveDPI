//! Installer orchestration contract.
//!
//! Every test drives Installer through a fake InstallerHost, so no test
//! registers a service, writes the registry or needs an elevated token. Real
//! files are copied inside a per-test temporary directory only.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use adpi_win::installer::{
    InstallOptions, InstallRecord, Installer, InstallerHost, INSTALL_RECORD_FILE,
    INSTALL_RECORD_SCHEMA_VERSION, OWNER_SID_FILE, SERVICE_BINARY_FILE,
};
use adpi_win::{Scm, ServiceControlError, ServiceState};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "adpi-installer-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

struct Fixture {
    root: PathBuf,
    source: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = temp_dir(tag);
        let source = root.join("payload");
        std::fs::create_dir_all(&source).expect("payload directory is created");
        let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
        for name in ["service.toml", "domains.toml", "strategies.toml"] {
            std::fs::copy(config.join(name), source.join(name)).expect("config fixture is copied");
        }
        std::fs::write(source.join(SERVICE_BINARY_FILE), b"fake service binary")
            .expect("service binary fixture is written");
        std::fs::create_dir_all(root.join("ProgramFiles")).expect("program files base exists");
        std::fs::create_dir_all(root.join("ProgramData")).expect("program data base exists");
        Self { root, source }
    }

    fn options(&self) -> InstallOptions {
        InstallOptions {
            source_dir: self.source.clone(),
            program_files_dir: self.root.join("ProgramFiles"),
            program_data_dir: self.root.join("ProgramData"),
        }
    }

    fn install_root(&self) -> PathBuf {
        self.options().install_root()
    }

    fn data_root(&self) -> PathBuf {
        self.options().data_root()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    CurrentUserSid,
    PrepareInstallRoot,
    PrepareDataRoot,
    WriteOwnerSid,
    RegisterEventLog,
    UnregisterEventLog,
}

struct FakeScm {
    elevated: bool,
    state: Mutex<ServiceState>,
    fail_create: bool,
    fail_stop: bool,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeScm {
    fn new(elevated: bool, state: ServiceState, calls: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            elevated,
            state: Mutex::new(state),
            fail_create: false,
            fail_stop: false,
            calls,
        }
    }

    fn set_state(&self, state: ServiceState) {
        *self.state.lock().expect("state lock") = state;
    }
}

impl Scm for FakeScm {
    fn is_elevated(&self) -> Result<bool, ServiceControlError> {
        self.calls
            .lock()
            .expect("call log")
            .push("is_elevated".into());
        Ok(self.elevated)
    }

    fn query(&self) -> Result<ServiceState, ServiceControlError> {
        self.calls.lock().expect("call log").push("query".into());
        let state = *self.state.lock().expect("state lock");
        if state == ServiceState::NotInstalled {
            Err(ServiceControlError::NotFound)
        } else {
            Ok(state)
        }
    }

    fn create(&self, executable_path: &Path) -> Result<(), ServiceControlError> {
        self.calls
            .lock()
            .expect("call log")
            .push(format!("create:{}", executable_path.display()));
        if self.fail_create {
            return Err(ServiceControlError::Scm("fake create failure".into()));
        }
        self.set_state(ServiceState::Stopped);
        Ok(())
    }

    fn start(&self) -> Result<(), ServiceControlError> {
        self.calls.lock().expect("call log").push("start".into());
        self.set_state(ServiceState::Running);
        Ok(())
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        self.calls.lock().expect("call log").push("stop".into());
        if self.fail_stop {
            return Err(ServiceControlError::Scm("fake stop failure".into()));
        }
        let mut state = self.state.lock().expect("state lock");
        if matches!(*state, ServiceState::Running | ServiceState::Paused) {
            *state = ServiceState::Stopped;
        }
        Ok(())
    }

    fn delete(&self) -> Result<(), ServiceControlError> {
        self.calls.lock().expect("call log").push("delete".into());
        let mut state = self.state.lock().expect("state lock");
        if *state == ServiceState::NotInstalled {
            return Err(ServiceControlError::NotFound);
        }
        *state = ServiceState::NotInstalled;
        Ok(())
    }
}

struct FakeHost {
    scm: FakeScm,
    sid: String,
    fail_at: Option<Stage>,
    calls: Arc<Mutex<Vec<String>>>,
    event_log_registered: Arc<Mutex<bool>>,
}

const TEST_USER_SID: &str = "S-1-5-21-1111-2222-3333-1001";

impl FakeHost {
    fn new(elevated: bool, state: ServiceState) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        Self {
            scm: FakeScm::new(elevated, state, Arc::clone(&calls)),
            sid: TEST_USER_SID.to_owned(),
            fail_at: None,
            calls,
            event_log_registered: Arc::new(Mutex::new(false)),
        }
    }

    fn failing(mut self, stage: Stage) -> Self {
        self.fail_at = Some(stage);
        self
    }

    fn scm_mut(&mut self) -> &mut FakeScm {
        &mut self.scm
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("call log").clone()
    }

    fn clear_calls(&self) {
        self.calls.lock().expect("call log").clear();
    }

    fn event_log_registered(&self) -> bool {
        *self.event_log_registered.lock().expect("event log flag")
    }

    fn log(&self, call: impl Into<String>) {
        self.calls.lock().expect("call log").push(call.into());
    }

    fn should_fail(&self, stage: Stage) -> bool {
        self.fail_at == Some(stage)
    }
}

impl InstallerHost for FakeHost {
    fn scm(&self) -> &dyn Scm {
        &self.scm
    }

    fn current_user_sid(&self) -> Result<String, ServiceControlError> {
        self.log("current_user_sid");
        if self.should_fail(Stage::CurrentUserSid) {
            return Err(ServiceControlError::Io("fake SID lookup failure".into()));
        }
        Ok(self.sid.clone())
    }

    fn prepare_install_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        self.log(format!("prepare_install_root:{}", path.display()));
        if self.should_fail(Stage::PrepareInstallRoot) {
            return Err(ServiceControlError::Io("fake install root failure".into()));
        }
        std::fs::create_dir(path).map_err(|error| ServiceControlError::Io(error.to_string()))
    }

    fn prepare_data_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        self.log(format!("prepare_data_root:{}", path.display()));
        if self.should_fail(Stage::PrepareDataRoot) {
            return Err(ServiceControlError::Io("fake data root failure".into()));
        }
        std::fs::create_dir(path).map_err(|error| ServiceControlError::Io(error.to_string()))
    }

    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError> {
        self.log(format!("write_owner_sid:{}", path.display()));
        if self.should_fail(Stage::WriteOwnerSid) {
            return Err(ServiceControlError::Io("fake owner.sid failure".into()));
        }
        std::fs::write(path, sid).map_err(|error| ServiceControlError::Io(error.to_string()))
    }

    fn register_event_log(&self) -> Result<(), ServiceControlError> {
        self.log("register_event_log");
        if self.should_fail(Stage::RegisterEventLog) {
            return Err(ServiceControlError::Io("fake Event Log failure".into()));
        }
        *self.event_log_registered.lock().expect("event log flag") = true;
        Ok(())
    }

    fn unregister_event_log(&self) -> Result<(), ServiceControlError> {
        self.log("unregister_event_log");
        if self.should_fail(Stage::UnregisterEventLog) {
            return Err(ServiceControlError::Io(
                "fake Event Log cleanup failure".into(),
            ));
        }
        *self.event_log_registered.lock().expect("event log flag") = false;
        Ok(())
    }
}

fn install_ok(fixture: &Fixture, host: &FakeHost) {
    Installer::new(host)
        .install(&fixture.options())
        .expect("install succeeds against the fake host");
}

#[test]
fn non_admin_install_has_no_side_effects() {
    let fixture = Fixture::new("non-admin");
    let host = FakeHost::new(false, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a non-admin install is rejected");

    assert_eq!(error, ServiceControlError::AdminRequired);
    assert_eq!(host.calls(), vec!["is_elevated".to_owned()]);
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    assert!(!host.event_log_registered());
}

#[test]
fn existing_service_is_not_overwritten() {
    let fixture = Fixture::new("existing-service");
    let host = FakeHost::new(true, ServiceState::Stopped);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("an existing service is not replaced");

    assert_eq!(error, ServiceControlError::AlreadyInstalled);
    let calls = host.calls();
    assert!(calls.iter().any(|call| call == "query"), "{calls:?}");
    assert!(
        !calls.iter().any(|call| call.starts_with("prepare_")
            || call == "register_event_log"
            || call.starts_with("create:")),
        "no mutation happens before the duplicate check: {calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn existing_install_or_data_root_is_not_overwritten() {
    for (tag, populate_install) in [("install-root", true), ("data-root", false)] {
        let fixture = Fixture::new(tag);
        let root = if populate_install {
            fixture.install_root()
        } else {
            fixture.data_root()
        };
        std::fs::create_dir_all(&root).expect("pre-existing root is created");
        std::fs::write(root.join("foreign.txt"), b"not ours").expect("foreign file is written");

        let host = FakeHost::new(true, ServiceState::NotInstalled);
        let error = Installer::new(&host)
            .install(&fixture.options())
            .expect_err("a pre-populated root is rejected");

        assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
        let calls = host.calls();
        assert!(
            !calls.iter().any(|call| call.starts_with("create:")
                || call == "register_event_log"
                || call.starts_with("write_owner_sid")),
            "{calls:?}"
        );
        assert_eq!(
            std::fs::read(root.join("foreign.txt")).expect("foreign file survives"),
            b"not ours"
        );
    }
}

#[test]
fn missing_source_file_fails_before_scm_create() {
    let fixture = Fixture::new("missing-source");
    std::fs::remove_file(fixture.source.join("strategies.toml")).expect("fixture is removed");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a missing source file is rejected");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("prepare_")
            || call == "register_event_log"
            || call.starts_with("create:")),
        "{calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn invalid_config_fails_before_scm_create() {
    let fixture = Fixture::new("invalid-config");
    std::fs::write(
        fixture.source.join("domains.toml"),
        "version = 1\n\n[[rules]]\npattern = \"localhost\"\naction = \"allow\"\nstrategy_candidates = []\n",
    )
    .expect("invalid config is written");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("invalid configuration is rejected");

    assert!(
        matches!(error, ServiceControlError::InvalidConfig(_)),
        "{error:?}"
    );
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("prepare_")
            || call == "register_event_log"
            || call.starts_with("create:")),
        "{calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn install_succeeds_and_records_paths() {
    let fixture = Fixture::new("success");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let report = Installer::new(&host)
        .install(&fixture.options())
        .expect("install succeeds");

    assert_eq!(report.install_root, fixture.install_root());
    assert_eq!(report.data_root, fixture.data_root());
    assert_eq!(report.service_state, ServiceState::Stopped);
    assert_eq!(
        std::fs::read(fixture.install_root().join(SERVICE_BINARY_FILE))
            .expect("service binary is copied"),
        b"fake service binary"
    );
    for name in ["service.toml", "domains.toml", "strategies.toml"] {
        assert!(
            fixture.data_root().join(name).is_file(),
            "{name} is copied to the data root"
        );
    }
    assert_eq!(
        std::fs::read_to_string(fixture.data_root().join(OWNER_SID_FILE))
            .expect("owner.sid is written"),
        TEST_USER_SID
    );
    assert!(host.event_log_registered());

    let recorded: InstallRecord = serde_json::from_slice(
        &std::fs::read(fixture.data_root().join(INSTALL_RECORD_FILE)).expect("install.json exists"),
    )
    .expect("install.json parses");
    assert_eq!(recorded.schema_version, INSTALL_RECORD_SCHEMA_VERSION);
    assert_eq!(recorded.service_name, "AdaptiveDPI");
    assert_eq!(recorded.product_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(recorded.install_root, fixture.install_root());
    assert_eq!(recorded.data_root, fixture.data_root());

    let calls = host.calls();
    let create = calls
        .iter()
        .position(|call| call.starts_with("create:"))
        .expect("service is registered");
    let event_log = calls
        .iter()
        .position(|call| call == "register_event_log")
        .expect("Event Log source is registered");
    assert!(
        event_log < create,
        "Event Log precedes SCM create: {calls:?}"
    );
}

#[test]
fn create_failure_rolls_back_files_and_event_log() {
    let fixture = Fixture::new("create-failure");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    host.scm_mut().fail_create = true;

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("SCM create failure is reported");

    assert_eq!(
        error,
        ServiceControlError::Scm("fake create failure".into())
    );
    assert!(!host.event_log_registered(), "Event Log source is removed");
    assert!(!fixture.install_root().exists(), "install root is removed");
    assert!(!fixture.data_root().exists(), "data root is removed");

    let calls = host.calls();
    let register = calls
        .iter()
        .position(|call| call == "register_event_log")
        .expect("Event Log source was registered");
    let unregister = calls
        .iter()
        .position(|call| call == "unregister_event_log")
        .expect("Event Log source is rolled back");
    assert!(register < unregister, "{calls:?}");
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "a failed create owns no service to delete: {calls:?}"
    );
}

#[test]
fn uninstall_rejects_missing_or_mismatched_record() {
    let fixture = Fixture::new("record-mismatch");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    let options = fixture.options();

    let error = Installer::new(&host)
        .uninstall(&options)
        .expect_err("a missing install record is rejected");
    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );

    let record_path = options.data_root().join(INSTALL_RECORD_FILE);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "schema version",
            serde_json::to_vec(&InstallRecord {
                schema_version: 2,
                product_version: "0.1.0".into(),
                service_name: "AdaptiveDPI".into(),
                install_root: options.install_root(),
                data_root: options.data_root(),
            })
            .expect("record serializes"),
        ),
        (
            "service name",
            serde_json::to_vec(&InstallRecord {
                schema_version: 1,
                product_version: "0.1.0".into(),
                service_name: "OtherProduct".into(),
                install_root: options.install_root(),
                data_root: options.data_root(),
            })
            .expect("record serializes"),
        ),
        (
            "install root",
            serde_json::to_vec(&InstallRecord {
                schema_version: 1,
                product_version: "0.1.0".into(),
                service_name: "AdaptiveDPI".into(),
                install_root: options.install_root().join("elsewhere"),
                data_root: options.data_root(),
            })
            .expect("record serializes"),
        ),
        (
            "data root",
            serde_json::to_vec(&InstallRecord {
                schema_version: 1,
                product_version: "0.1.0".into(),
                service_name: "AdaptiveDPI".into(),
                install_root: options.install_root(),
                data_root: options.data_root().join("elsewhere"),
            })
            .expect("record serializes"),
        ),
        ("not json", b"{not json".to_vec()),
        (
            "unknown field",
            br#"{"schema_version":1,"product_version":"0.1.0","service_name":"AdaptiveDPI","install_root":"C:\\x","data_root":"C:\\y","extra":true}"#.to_vec(),
        ),
    ];

    for (label, bytes) in cases {
        std::fs::create_dir_all(options.data_root()).expect("data root exists");
        std::fs::write(&record_path, &bytes).expect("record is written");
        let error = Installer::new(&host).uninstall(&options).expect_err(label);
        assert!(
            matches!(error, ServiceControlError::InstallRecord(_)),
            "{label}: {error:?}"
        );
    }

    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "delete" || call == "stop"),
        "a rejected uninstall changes nothing: {calls:?}"
    );
}

#[test]
fn uninstall_without_service_cleans_owned_files() {
    let fixture = Fixture::new("uninstall-no-service");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.scm_mut().set_state(ServiceState::NotInstalled);
    host.clear_calls();

    let report = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall completes without a registered service");

    assert_eq!(report.install_root, fixture.install_root());
    assert_eq!(report.data_root, fixture.data_root());
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    assert!(!host.event_log_registered());
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "stop"),
        "a missing service is not stopped: {calls:?}"
    );
    assert!(
        calls.iter().any(|call| call == "unregister_event_log"),
        "{calls:?}"
    );
}

#[test]
fn uninstall_stops_before_delete() {
    let fixture = Fixture::new("uninstall-running");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.scm_mut().set_state(ServiceState::Running);
    host.clear_calls();

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall stops and removes a running install");

    let calls = host.calls();
    let stop = calls
        .iter()
        .position(|call| call == "stop")
        .expect("the service is stopped");
    let delete = calls
        .iter()
        .position(|call| call == "delete")
        .expect("the service is deleted");
    assert!(stop < delete, "stop precedes delete: {calls:?}");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_stop_failure_keeps_files() {
    let fixture = Fixture::new("uninstall-stop-failure");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.scm_mut().set_state(ServiceState::Running);
    host.scm_mut().fail_stop = true;
    host.clear_calls();

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a failed stop blocks uninstall");

    assert!(matches!(error, ServiceControlError::Scm(_)), "{error:?}");
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "files and the service survive a failed stop: {calls:?}"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
    assert!(host.event_log_registered());
}

#[test]
fn uninstall_removes_service_state_and_logs() {
    let fixture = Fixture::new("uninstall-state");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);

    // The config store and the audit log write their own files after install;
    // uninstall owns them and must not leave residue behind.
    let data_root = fixture.data_root();
    std::fs::write(data_root.join("active.toml"), b"version = 1\n")
        .expect("active snapshot is written");
    std::fs::write(data_root.join(".config.lock"), b"").expect("lock file is written");
    let logs = data_root.join("logs");
    std::fs::create_dir(&logs).expect("log directory is created");
    for name in [
        "adaptivedpi.log",
        "adaptivedpi.log.1",
        "adaptivedpi.log.rotate",
    ] {
        std::fs::write(logs.join(name), b"entry\n").expect("log file is written");
    }

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall removes the recorded and service-owned state");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_refuses_unknown_data_root_entries() {
    let fixture = Fixture::new("uninstall-foreign-entry");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    std::fs::write(fixture.data_root().join("foreign.txt"), b"not ours")
        .expect("foreign file is written");

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("an unknown entry blocks uninstall");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "nothing is deleted before the data root is understood: {calls:?}"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
    assert_eq!(
        std::fs::read(fixture.data_root().join("foreign.txt")).expect("foreign file survives"),
        b"not ours"
    );
}

#[test]
fn uninstall_refuses_to_delete_through_unexpected_entries() {
    let fixture = Fixture::new("uninstall-unexpected-entry");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.clear_calls();

    // A directory where an owned configuration file is expected is not an
    // artifact this install created; uninstall must refuse before deleting
    // anything instead of recursing through it.
    let config = fixture.data_root().join("service.toml");
    std::fs::remove_file(&config).expect("fixture file is removed");
    std::fs::create_dir(&config).expect("unexpected directory is created");

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("an unexpected entry blocks uninstall");

    assert!(
        matches!(
            error,
            ServiceControlError::InstallRecord(_) | ServiceControlError::Io(_)
        ),
        "{error:?}"
    );
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "nothing is deleted when an owned path is not what was recorded: {calls:?}"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
    assert!(host.event_log_registered());
}

#[test]
fn current_user_sid_failure_has_no_side_effects() {
    let fixture = Fixture::new("sid-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::CurrentUserSid);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("an unavailable user SID blocks install");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("prepare_")
            || call == "register_event_log"
            || call.starts_with("create:")),
        "{calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn service_account_owner_sid_is_rejected() {
    let fixture = Fixture::new("service-sid");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    host.sid = "S-1-5-18".to_owned();

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a service account cannot own the user pipe");

    assert!(
        matches!(
            error,
            ServiceControlError::InvalidConfig(_) | ServiceControlError::Io(_)
        ),
        "{error:?}"
    );
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("prepare_")
            || call == "register_event_log"
            || call.starts_with("create:")),
        "{calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn install_root_creation_failure_has_no_side_effects() {
    let fixture = Fixture::new("install-root-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::PrepareInstallRoot);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a failed install root is reported");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    assert!(!host.event_log_registered());
    let calls = host.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("prepare_data_root")
                || call.starts_with("create:")
                || call == "register_event_log"),
        "{calls:?}"
    );
}

#[test]
fn data_root_failure_rolls_back_install_root() {
    let fixture = Fixture::new("data-root-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::PrepareDataRoot);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a failed data root is reported");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        !fixture.install_root().exists(),
        "install root is rolled back"
    );
    assert!(!fixture.data_root().exists());
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("create:")),
        "{calls:?}"
    );
}

#[test]
fn owner_sid_failure_rolls_back_directories() {
    let fixture = Fixture::new("owner-sid-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::WriteOwnerSid);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a failed owner.sid is reported");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    assert!(!host.event_log_registered());
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("create:")),
        "{calls:?}"
    );
}

#[test]
fn event_log_failure_rolls_back_copied_files() {
    let fixture = Fixture::new("event-log-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::RegisterEventLog);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a failed Event Log registration is reported");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    let calls = host.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("create:") || call == "unregister_event_log"),
        "nothing was registered, so nothing is unregistered: {calls:?}"
    );
}

#[test]
fn rollback_keeps_the_original_error_when_cleanup_fails() {
    let fixture = Fixture::new("rollback-cleanup-failure");
    let mut host =
        FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::UnregisterEventLog);
    host.scm_mut().fail_create = true;

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("the create failure is reported");

    assert_eq!(
        error,
        ServiceControlError::Scm("fake create failure".into()),
        "cleanup failures do not mask the original error"
    );
    assert!(
        !fixture.install_root().exists(),
        "files are still removed when Event Log cleanup fails"
    );
    assert!(!fixture.data_root().exists());
}
