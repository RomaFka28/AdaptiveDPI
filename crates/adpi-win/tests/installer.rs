//! Installer orchestration contract.
//!
//! Every test drives Installer through a fake InstallerHost, so no test
//! registers a service, writes the registry or needs an elevated token. Real
//! files are copied inside a per-test temporary directory only.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const FILE_SHARE_READ: u32 = 0x0000_0001;

use adpi_win::installer::{
    install_record_temporary_path, read_install_record, write_install_record, InstallOptions,
    InstallRecord, Installer, InstallerHost, WindivertRemoval, INSTALL_RECORD_FILE,
    INSTALL_RECORD_SCHEMA_VERSION, MAX_INSTALL_ID_BYTES, OWNER_SID_FILE, SERVICE_BINARY_FILE,
};
use adpi_win::installer_windows::reap_stale_staging_roots;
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
    DetachWindivert,
}

struct FakeScm {
    elevated: bool,
    state: Mutex<ServiceState>,
    /// How many queries still see the object after delete, like SCM does while
    /// the marked-for-deletion service has open handles.
    delete_lag: Mutex<usize>,
    pending_delete: Mutex<usize>,
    fail_create: bool,
    fail_stop: bool,
    /// When set, every query and delete answers `MarkedForDeletion`.
    marked_for_deletion: Mutex<bool>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeScm {
    fn new(elevated: bool, state: ServiceState, calls: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            elevated,
            state: Mutex::new(state),
            delete_lag: Mutex::new(0),
            pending_delete: Mutex::new(0),
            fail_create: false,
            fail_stop: false,
            marked_for_deletion: Mutex::new(false),
            calls,
        }
    }

    fn set_marked_for_deletion(&self, marked: bool) {
        *self.marked_for_deletion.lock().expect("marked lock") = marked;
    }

    fn set_state(&self, state: ServiceState) {
        *self.state.lock().expect("state lock") = state;
    }

    fn set_delete_lag(&self, lag: usize) {
        *self.delete_lag.lock().expect("lag lock") = lag;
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
        if *self.marked_for_deletion.lock().expect("marked lock") {
            return Err(ServiceControlError::MarkedForDeletion);
        }
        let mut pending = self.pending_delete.lock().expect("pending lock");
        if *pending > 0 {
            *pending -= 1;
            if *pending == 0 {
                *self.state.lock().expect("state lock") = ServiceState::NotInstalled;
                return Err(ServiceControlError::NotFound);
            }
            return Ok(*self.state.lock().expect("state lock"));
        }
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
        if *self.marked_for_deletion.lock().expect("marked lock") {
            return Err(ServiceControlError::MarkedForDeletion);
        }
        let mut state = self.state.lock().expect("state lock");
        if *state == ServiceState::NotInstalled {
            return Err(ServiceControlError::NotFound);
        }
        let lag = *self.delete_lag.lock().expect("lag lock");
        if lag == 0 {
            *state = ServiceState::NotInstalled;
        } else {
            *self.pending_delete.lock().expect("pending lock") = lag;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredSource {
    install_root: PathBuf,
    install_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegisterMode {
    Complete,
    Partial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordConflict {
    None,
    Record,
    Temporary,
}

struct FakeHost {
    scm: FakeScm,
    sid: String,
    fail_at: Option<Stage>,
    calls: Arc<Mutex<Vec<String>>>,
    registered: Arc<Mutex<Option<RegisteredSource>>>,
    register_mode: RegisterMode,
    record_conflict: RecordConflict,
    preserved: Arc<Mutex<Vec<String>>>,
    apply_preserved: Arc<Mutex<Option<Vec<String>>>>,
    preflight_failure: Arc<Mutex<Option<ServiceControlError>>>,
    prepare_failure: Arc<Mutex<Option<ServiceControlError>>>,
    detach_saw_install_files: Arc<Mutex<Option<bool>>>,
    data_extras: &'static [&'static str],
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
            registered: Arc::new(Mutex::new(None)),
            register_mode: RegisterMode::Complete,
            record_conflict: RecordConflict::None,
            preserved: Arc::new(Mutex::new(Vec::new())),
            apply_preserved: Arc::new(Mutex::new(None)),
            preflight_failure: Arc::new(Mutex::new(None)),
            prepare_failure: Arc::new(Mutex::new(None)),
            detach_saw_install_files: Arc::new(Mutex::new(None)),
            data_extras: &[],
        }
    }

    fn with_data_extras(mut self, extras: &'static [&'static str]) -> Self {
        self.data_extras = extras;
        self
    }

    /// Whether the service binary was still present when the driver detach
    /// ran; `None` means the detach was never reached.
    fn detach_saw_install_files(&self) -> Option<bool> {
        *self.detach_saw_install_files.lock().expect("detach lock")
    }

    fn set_preserved(&self, names: &[&str]) {
        *self.preserved.lock().expect("preserved lock") =
            names.iter().map(|name| (*name).to_owned()).collect();
    }

    fn set_apply_preserved(&self, names: &[&str]) {
        *self.apply_preserved.lock().expect("apply preserved lock") =
            Some(names.iter().map(|name| (*name).to_owned()).collect());
    }

    fn fail_prepare(&self, message: &str) {
        *self.prepare_failure.lock().expect("prepare lock") =
            Some(ServiceControlError::Io(message.to_owned()));
    }

    fn fail_preflight(&self, message: &str) {
        *self.preflight_failure.lock().expect("preflight lock") =
            Some(ServiceControlError::InstallRecord(message.to_owned()));
    }

    fn clear_preflight(&self) {
        *self.preflight_failure.lock().expect("preflight lock") = None;
    }

    fn with_record_conflict(mut self) -> Self {
        self.record_conflict = RecordConflict::Record;
        self
    }

    fn with_temporary_conflict(mut self) -> Self {
        self.record_conflict = RecordConflict::Temporary;
        self
    }

    fn failing(mut self, stage: Stage) -> Self {
        self.fail_at = Some(stage);
        self
    }

    fn with_register_mode(mut self, mode: RegisterMode) -> Self {
        self.register_mode = mode;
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
        self.registered.lock().expect("event log state").is_some()
    }

    fn registered_source(&self) -> Option<RegisteredSource> {
        self.registered.lock().expect("event log state").clone()
    }

    /// Replaces the registered source with a foreign one, as if another
    /// install had claimed the fixed key.
    fn replace_with_foreign_source(&self, install_root: PathBuf) {
        *self.registered.lock().expect("event log state") = Some(RegisteredSource {
            install_root,
            install_id: "foreign-install".to_owned(),
        });
    }

    /// Restores the marker of the most recent successful install.
    fn restore_source(&self, source: RegisteredSource) {
        *self.registered.lock().expect("event log state") = Some(source);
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

    fn data_root_extra_entries(&self) -> &'static [&'static str] {
        self.data_extras
    }

    fn prepare_data_root(&self, path: &Path) -> Result<(), ServiceControlError> {
        self.log(format!("prepare_data_root:{}", path.display()));
        if self.should_fail(Stage::PrepareDataRoot) {
            return Err(ServiceControlError::Io("fake data root failure".into()));
        }
        std::fs::create_dir(path).map_err(|error| ServiceControlError::Io(error.to_string()))?;
        match self.record_conflict {
            RecordConflict::None => {}
            RecordConflict::Record => {
                // Simulates a file that appeared between the empty-root check
                // and record publication; publishing must fail without
                // deleting this foreign file.
                std::fs::write(path.join(INSTALL_RECORD_FILE), b"foreign record")
                    .map_err(|error| ServiceControlError::Io(error.to_string()))?;
            }
            RecordConflict::Temporary => {
                // Simulates a foreign temporary file: it must survive the
                // failed install untouched.
                std::fs::write(
                    path.join(format!("{INSTALL_RECORD_FILE}.tmp")),
                    b"foreign temporary",
                )
                .map_err(|error| ServiceControlError::Io(error.to_string()))?;
            }
        }
        Ok(())
    }

    fn write_owner_sid(&self, path: &Path, sid: &str) -> Result<(), ServiceControlError> {
        self.log(format!("write_owner_sid:{}", path.display()));
        if self.should_fail(Stage::WriteOwnerSid) {
            return Err(ServiceControlError::Io("fake owner.sid failure".into()));
        }
        std::fs::write(path, sid).map_err(|error| ServiceControlError::Io(error.to_string()))
    }

    fn register_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        self.log(format!(
            "register_event_log:{}:{install_id}",
            install_root.display()
        ));
        let source = RegisteredSource {
            install_root: install_root.to_path_buf(),
            install_id: install_id.to_owned(),
        };
        if self.should_fail(Stage::RegisterEventLog) {
            return Err(ServiceControlError::Io("fake Event Log failure".into()));
        }
        match self.register_mode {
            RegisterMode::Complete => {
                *self.registered.lock().expect("event log state") = Some(source);
                Ok(())
            }
            RegisterMode::Partial => {
                // The marker was written, a later value failed: the key exists
                // but the call reports an error.
                *self.registered.lock().expect("event log state") = Some(source);
                Err(ServiceControlError::Io(
                    "fake partial Event Log registration".into(),
                ))
            }
        }
    }

    fn prepare_windivert(&self, _staging_parent: &Path) -> Result<(), ServiceControlError> {
        if let Some(error) = self.prepare_failure.lock().expect("prepare lock").take() {
            return Err(error);
        }
        Ok(())
    }

    fn reap_stale_staging(
        &self,
        data_root: &Path,
        staging_parent: &Path,
    ) -> Result<(), ServiceControlError> {
        self.log("reap_stale_staging");
        reap_stale_staging_roots(data_root, staging_parent)
    }

    fn preflight_windivert(
        &self,
        _install_root: &Path,
        _data_root: &Path,
    ) -> Result<WindivertRemoval, ServiceControlError> {
        self.log("preflight_windivert");
        if let Some(error) = self
            .preflight_failure
            .lock()
            .expect("preflight lock")
            .take()
        {
            return Err(error);
        }
        Ok(WindivertRemoval {
            removed: Vec::new(),
            preserved: self.preserved.lock().expect("preserved lock").clone(),
        })
    }

    fn uninstall_windivert(
        &self,
        _install_root: &Path,
        _data_root: &Path,
    ) -> Result<WindivertRemoval, ServiceControlError> {
        let preserved = self
            .apply_preserved
            .lock()
            .expect("apply preserved lock")
            .clone()
            .unwrap_or_else(|| self.preserved.lock().expect("preserved lock").clone());
        Ok(WindivertRemoval {
            removed: Vec::new(),
            preserved,
        })
    }

    fn unregister_event_log(
        &self,
        install_root: &Path,
        install_id: &str,
    ) -> Result<(), ServiceControlError> {
        self.log(format!(
            "unregister_event_log:{}:{install_id}",
            install_root.display()
        ));
        if self.should_fail(Stage::UnregisterEventLog) {
            return Err(ServiceControlError::Io(
                "fake Event Log cleanup failure".into(),
            ));
        }
        let mut registered = self.registered.lock().expect("event log state");
        match registered.as_ref() {
            None => Ok(()),
            Some(source)
                if source.install_root == install_root && source.install_id == install_id =>
            {
                *registered = None;
                Ok(())
            }
            Some(_) => Err(ServiceControlError::Io(
                "fake Event Log marker mismatch; refusing to delete it".into(),
            )),
        }
    }

    fn detach_windivert_driver(&self, install_root: &Path) -> Result<(), ServiceControlError> {
        self.log(format!(
            "detach_windivert_driver:{}",
            install_root.display()
        ));
        *self.detach_saw_install_files.lock().expect("detach lock") =
            Some(install_root.join(SERVICE_BINARY_FILE).is_file());
        if self.should_fail(Stage::DetachWindivert) {
            return Err(ServiceControlError::StopTimeout(ServiceState::Running));
        }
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
            || call.starts_with("register_event_log:")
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
                || call.starts_with("register_event_log:")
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
            || call.starts_with("register_event_log:")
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
            || call.starts_with("register_event_log:")
            || call.starts_with("create:")),
        "{calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn record_publication_conflict_preserves_the_foreign_record() {
    let fixture = Fixture::new("record-conflict");
    let host = FakeHost::new(true, ServiceState::NotInstalled).with_record_conflict();

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a foreign install.json fails the install");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        !fixture.install_root().exists(),
        "the install root is rolled back"
    );
    assert!(
        fixture.data_root().exists(),
        "the data root stays because it holds a foreign file"
    );
    assert_eq!(
        std::fs::read(fixture.data_root().join(INSTALL_RECORD_FILE))
            .expect("the foreign record survives"),
        b"foreign record",
        "a record this install did not publish is never deleted"
    );
    assert!(
        !install_record_temporary_path(&fixture.data_root().join(INSTALL_RECORD_FILE)).exists(),
        "the temporary created by this attempt is cleaned up"
    );
}

#[test]
fn temporary_conflict_preserves_the_foreign_temporary() {
    let fixture = Fixture::new("temporary-conflict");
    let host = FakeHost::new(true, ServiceState::NotInstalled).with_temporary_conflict();

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a foreign install.json.tmp fails the install");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        !fixture.install_root().exists(),
        "the install root is rolled back"
    );
    let temporary = install_record_temporary_path(&fixture.data_root().join(INSTALL_RECORD_FILE));
    assert_eq!(
        std::fs::read(&temporary).expect("the foreign temporary survives"),
        b"foreign temporary",
        "a temporary this install did not create is never deleted"
    );
    assert!(
        !fixture.data_root().join(INSTALL_RECORD_FILE).exists(),
        "no record is published over the foreign temporary"
    );
}

#[test]
fn install_record_is_never_overwritten() {
    let fixture = Fixture::new("record-overwrite");
    let data_root = fixture.data_root();
    std::fs::create_dir_all(&data_root).expect("data root is created");
    let path = data_root.join(INSTALL_RECORD_FILE);
    let record = InstallRecord {
        schema_version: INSTALL_RECORD_SCHEMA_VERSION,
        product_version: "0.1.0".to_owned(),
        service_name: "AdaptiveDPI".to_owned(),
        install_id: "test-install-id".to_owned(),
        install_root: fixture.install_root(),
        data_root: data_root.clone(),
    };
    write_install_record(&path, &record).expect("the first record is written");

    let mut replacement = record.clone();
    replacement.product_version = "9.9.9".to_owned();
    let error = write_install_record(&path, &replacement)
        .expect_err("an existing record is never replaced");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    let kept = read_install_record(&path).expect("the original record is intact");
    assert_eq!(kept, record);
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
    assert!(
        !install_record_temporary_path(&fixture.data_root().join(INSTALL_RECORD_FILE)).exists(),
        "a successful install leaves no install.json.tmp"
    );
    assert!(recorded.install_id.len() <= MAX_INSTALL_ID_BYTES);
    assert!(
        recorded
            .install_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "the install id is a marker, not a path: {:?}",
        recorded.install_id
    );
    let source = host
        .registered_source()
        .expect("the Event Log source is registered");
    assert_eq!(source.install_root, fixture.install_root());
    assert_eq!(
        source.install_id, recorded.install_id,
        "the registry marker and the install record agree"
    );

    let calls = host.calls();
    let create = calls
        .iter()
        .position(|call| call.starts_with("create:"))
        .expect("service is registered");
    let event_log = calls
        .iter()
        .position(|call| call.starts_with("register_event_log:"))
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
        .position(|call| call.starts_with("register_event_log:"))
        .expect("Event Log source was registered");
    let unregister = calls
        .iter()
        .position(|call| call.starts_with("unregister_event_log:"))
        .expect("Event Log source is rolled back");
    assert!(register < unregister, "{calls:?}");
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "a failed create owns no service to delete: {calls:?}"
    );
}

#[test]
fn partial_event_log_registration_is_rolled_back() {
    let fixture = Fixture::new("partial-event-log");
    let host =
        FakeHost::new(true, ServiceState::NotInstalled).with_register_mode(RegisterMode::Partial);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a partial Event Log registration is reported");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        !host.event_log_registered(),
        "rollback removes the partially registered source"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());

    let calls = host.calls();
    let register = calls
        .iter()
        .position(|call| call.starts_with("register_event_log:"))
        .expect("registration was attempted");
    let unregister = calls
        .iter()
        .position(|call| call.starts_with("unregister_event_log:"))
        .expect("cleanup retried the registration");
    assert!(register < unregister, "{calls:?}");
    assert_eq!(
        calls[register].replacen("register_event_log", "unregister_event_log", 1),
        calls[unregister],
        "cleanup uses the same install root and install id: {calls:?}"
    );
}

#[test]
fn event_log_marker_mismatch_is_not_deleted() {
    let fixture = Fixture::new("event-log-foreign");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    let owned = host
        .registered_source()
        .expect("this install registered the source");
    host.replace_with_foreign_source(fixture.install_root());

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a foreign Event Log marker blocks uninstall");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        host.event_log_registered(),
        "a source with another marker is never deleted"
    );
    assert!(
        fixture.data_root().join(INSTALL_RECORD_FILE).is_file(),
        "the record stays so the operator can retry"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());

    host.restore_source(owned);
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall succeeds once the marker matches again");
    assert!(!host.event_log_registered());
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

fn open_without_delete_sharing(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .expect("the log opens for reading without delete sharing")
}

#[test]
fn log_cleanup_failure_keeps_the_install_record() {
    let fixture = Fixture::new("log-cleanup-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);

    let logs = fixture.data_root().join("logs");
    std::fs::create_dir(&logs).expect("log directory is created");
    let log = logs.join("adaptivedpi.log");
    std::fs::write(&log, b"entry\n").expect("log file is written");
    // Hold the log open without FILE_SHARE_DELETE. This blocks deletion
    // deterministically even when the test runner is an administrator, unlike
    // DACL-based obstruction that elevated CI can bypass.
    let handle = open_without_delete_sharing(&log);

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a log that cannot be removed blocks uninstall");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(
        fixture.data_root().join(INSTALL_RECORD_FILE).is_file(),
        "the record is only removed after logs and the install root are gone"
    );
    assert!(
        fixture.install_root().exists(),
        "the install root is cleaned after the logs"
    );

    // Retry after the obstruction is removed: the record is still there.
    drop(handle);
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall retries from the retained record");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_rejects_missing_or_mismatched_record() {
    let fixture = Fixture::new("record-mismatch");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    let options = fixture.options();

    // A root that still exists without a record must fail closed: the
    // installer never guesses which files under it are its own.
    std::fs::create_dir_all(options.install_root()).expect("install root exists");
    std::fs::write(
        options.install_root().join(SERVICE_BINARY_FILE),
        b"foreign binary",
    )
    .expect("foreign binary is written");
    let error = Installer::new(&host)
        .uninstall(&options)
        .expect_err("an install root without a record is rejected");
    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    assert!(
        options.install_root().join(SERVICE_BINARY_FILE).is_file(),
        "the foreign install root survives the rejected uninstall"
    );
    std::fs::remove_dir_all(options.install_root()).expect("install root is removed");

    std::fs::create_dir_all(options.data_root()).expect("data root exists");
    let error = Installer::new(&host)
        .uninstall(&options)
        .expect_err("a data root without a record is rejected");
    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    std::fs::remove_dir_all(options.data_root()).expect("data root is removed");

    let record_path = options.data_root().join(INSTALL_RECORD_FILE);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "schema version",
            serde_json::to_vec(&InstallRecord {
                schema_version: 2,
                product_version: "0.1.0".into(),
                service_name: "AdaptiveDPI".into(),
                install_id: "test-install-id".into(),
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
                install_id: "test-install-id".into(),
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
                install_id: "test-install-id".into(),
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
                install_id: "test-install-id".into(),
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
        calls
            .iter()
            .any(|call| call.starts_with("unregister_event_log:")),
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
fn uninstall_waits_for_the_deleted_service_object_to_disappear() {
    let fixture = Fixture::new("uninstall-delete-lag");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.scm_mut().set_state(ServiceState::Running);
    // SCM keeps a deleted service visible while handles stay open; the files
    // must not be removed in that window.
    host.scm_mut().set_delete_lag(2);
    host.clear_calls();

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall waits for the service object to disappear");

    let calls = host.calls();
    let delete = calls
        .iter()
        .position(|call| call == "delete")
        .expect("the service is deleted");
    let queries_after_delete = calls[delete..]
        .iter()
        .filter(|call| *call == "query")
        .count();
    assert!(
        queries_after_delete >= 2,
        "delete is followed by polls until the object is gone: {calls:?}"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_detaches_the_driver_between_service_delete_and_event_log() {
    let fixture = Fixture::new("uninstall-detach-order");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.scm_mut().set_state(ServiceState::Running);
    host.clear_calls();

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall detaches the driver and removes the install");

    let calls = host.calls();
    let stop = calls
        .iter()
        .position(|call| call == "stop")
        .expect("the service is stopped");
    let delete = calls
        .iter()
        .position(|call| call == "delete")
        .expect("the service is deleted");
    let detach = calls
        .iter()
        .position(|call| call.starts_with("detach_windivert_driver:"))
        .expect("the driver is detached");
    let unregister = calls
        .iter()
        .position(|call| call.starts_with("unregister_event_log:"))
        .expect("the Event Log source is unregistered");
    assert!(stop < delete, "stop precedes delete: {calls:?}");
    assert!(
        delete < detach,
        "the product service is deleted before the driver is detached: {calls:?}"
    );
    assert!(
        detach < unregister,
        "the driver is detached before the Event Log source: {calls:?}"
    );
    assert_eq!(
        host.detach_saw_install_files(),
        Some(true),
        "the service binary is still present when the driver is detached"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn a_failed_driver_detach_aborts_before_file_removal() {
    let fixture = Fixture::new("uninstall-detach-failure");
    let host = FakeHost::new(true, ServiceState::NotInstalled).failing(Stage::DetachWindivert);
    install_ok(&fixture, &host);
    host.clear_calls();

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a failed detach aborts the uninstall");

    assert_eq!(
        error,
        ServiceControlError::StopTimeout(ServiceState::Running)
    );
    let calls = host.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("unregister_event_log:")),
        "the Event Log source survives a failed detach: {calls:?}"
    );
    assert!(
        fixture.install_root().join(SERVICE_BINARY_FILE).is_file(),
        "the service binary survives a failed detach"
    );
    assert!(
        fixture.data_root().join(INSTALL_RECORD_FILE).is_file(),
        "the install record survives a failed detach"
    );
    assert!(host.event_log_registered());
}

#[test]
fn a_second_uninstall_on_an_absent_install_succeeds() {
    let fixture = Fixture::new("uninstall-idempotent");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the first uninstall succeeds");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    host.clear_calls();

    let report = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("a second uninstall on an absent install succeeds");

    assert_eq!(report.install_root, fixture.install_root());
    assert_eq!(report.data_root, fixture.data_root());
    assert!(
        report.preserved_files.is_empty(),
        "an absent install preserves nothing: {:?}",
        report.preserved_files
    );
    let calls = host.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.starts_with("detach_windivert_driver:")
                || call == "stop"
                || call == "delete"
                || call.starts_with("unregister_event_log:")),
        "an absent install triggers no file or driver cleanup: {calls:?}"
    );
    // The single allowed SCM read proves that no service entry survived: a
    // leftover entry is the one artifact an absent install still removes.
    assert_eq!(calls.iter().filter(|call| *call == "query").count(), 1);
}

#[test]
fn an_absent_install_accepts_a_marked_for_deletion_entry() {
    let fixture = Fixture::new("uninstall-marked");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the first uninstall succeeds");
    host.clear_calls();
    host.scm_mut().set_marked_for_deletion(true);

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("an entry that is already being deleted is not a failure");

    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "delete"),
        "nothing can be deleted once the SCM marked the entry: {calls:?}"
    );
}

#[test]
fn uninstall_of_an_absent_install_removes_a_leftover_service_entry() {
    let fixture = Fixture::new("uninstall-leftover-service");
    let mut host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the first uninstall succeeds");
    host.clear_calls();
    // Simulate an uninstall that removed every file but left the SCM entry,
    // which is what blocks a later install with `already_installed`.
    host.scm_mut().set_state(ServiceState::Stopped);

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("a leftover service entry is removed by the next uninstall");

    let calls = host.calls();
    assert!(
        calls.iter().any(|call| call == "delete"),
        "the leftover entry must be deleted: {calls:?}"
    );
    assert_eq!(
        host.scm().query().unwrap_or(ServiceState::NotInstalled),
        ServiceState::NotInstalled,
        "the service entry is gone after the uninstall"
    );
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
    // The learned-rank writer runs while the service is up: its state and
    // cooperative locks must not block or survive uninstall.
    for name in [
        "learned-state.json",
        ".learned-state.lock",
        ".learned-state.lock.takeover",
    ] {
        std::fs::write(data_root.join(name), b"{}").expect("learned state is written");
    }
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
fn uninstall_removes_stranded_atomic_temporaries() {
    let fixture = Fixture::new("uninstall-temporaries");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);

    // A crash between create_new and rename leaves these behind; a crash
    // during log rotation leaves the backup. They are product garbage and must
    // not block uninstall.
    let data_root = fixture.data_root();
    for name in [
        ".active.toml.4242.1700000000.7.tmp",
        ".learned-state.json.4242.1700000001.8.tmp",
        "install.json.tmp",
        "owner.sid.tmp-4242",
    ] {
        std::fs::write(data_root.join(name), b"{}").expect("temporary is written");
    }
    let logs = data_root.join("logs");
    std::fs::create_dir(&logs).expect("log directory is created");
    std::fs::write(logs.join("adaptivedpi.log.1.old.abcdef"), b"entry\n")
        .expect("rotation backup is written");

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("stranded temporaries do not block uninstall");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_removes_the_driver_record_temporary() {
    let fixture = Fixture::new("uninstall-driver-temp");
    let host = FakeHost::new(true, ServiceState::NotInstalled)
        .with_data_extras(adpi_win::installer::windivert_data_root_file_names());
    install_ok(&fixture, &host);
    std::fs::write(fixture.data_root().join("windivert.json.tmp"), b"{}")
        .expect("payload temporary is written");
    // Verification also accepts the log directory name, so a temporary of that
    // name must be swept too or the data root stays non-empty.
    std::fs::write(fixture.data_root().join("logs.tmp"), b"{}")
        .expect("log-directory temporary is written");

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("a temporary of the payload record does not block uninstall");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_rejects_temporary_lookalikes() {
    let fixture = Fixture::new("uninstall-lookalike");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    let lookalike = fixture.data_root().join("learned-state.json.bak");
    for name in [
        "learned-state.json.bak",
        "install.jsonx.tmp",
        "owner.sidx.tmp-1",
        "active.toml.backup.2026.1.tmp",
    ] {
        std::fs::write(fixture.data_root().join(name), b"not ours").expect("lookalike is written");
    }

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a near miss is still a foreign entry");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    assert!(
        std::fs::read(&lookalike).expect("lookalike survives") == b"not ours",
        "the foreign file is preserved"
    );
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
            || call.starts_with("register_event_log:")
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
            || call.starts_with("register_event_log:")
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
                || call.starts_with("register_event_log:")),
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
        !calls.iter().any(|call| call.starts_with("create:")),
        "{calls:?}"
    );
    let register = calls
        .iter()
        .position(|call| call.starts_with("register_event_log:"))
        .expect("registration was attempted");
    let unregister = calls
        .iter()
        .position(|call| call.starts_with("unregister_event_log:"))
        .expect("the attempt is tracked before the call, so cleanup retries it");
    assert!(register < unregister, "{calls:?}");
    assert!(
        !host.event_log_registered(),
        "the failed registration left no source behind"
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

#[test]
fn uninstall_preserves_foreign_install_root_entries_and_stops_the_service() {
    let fixture = Fixture::new("uninstall-foreign-install-root");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    std::fs::write(fixture.install_root().join("Foreign.dll"), b"foreign DLL")
        .expect("foreign DLL");
    std::fs::write(
        fixture.install_root().join("Foreign-NOTICE.txt"),
        b"foreign document",
    )
    .expect("foreign document");
    host.set_preserved(&["Foreign.dll", "Foreign-NOTICE.txt"]);
    host.clear_calls();

    let report = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("foreign entries do not abort uninstall");

    assert_eq!(
        report.preserved_files,
        vec!["Foreign.dll".to_owned(), "Foreign-NOTICE.txt".to_owned()]
    );
    assert_eq!(
        std::fs::read(fixture.install_root().join("Foreign.dll")).expect("foreign DLL survives"),
        b"foreign DLL"
    );
    assert_eq!(
        std::fs::read(fixture.install_root().join("Foreign-NOTICE.txt"))
            .expect("foreign document survives"),
        b"foreign document"
    );
    assert!(!fixture.install_root().join(SERVICE_BINARY_FILE).exists());
    assert!(
        fixture.data_root().join(INSTALL_RECORD_FILE).is_file(),
        "a preserved payload keeps the record needed for a retry"
    );
    assert!(!host.event_log_registered());
    let calls = host.calls();
    let preflight = calls
        .iter()
        .position(|call| call == "preflight_windivert")
        .expect("preflight is recorded");
    let delete = calls
        .iter()
        .position(|call| call == "delete")
        .expect("delete is recorded");
    assert!(
        preflight < delete,
        "the plan is known before deletion: {calls:?}"
    );
}

#[test]
fn a_corrupt_windivert_record_blocks_before_service_or_event_log_deletion() {
    let fixture = Fixture::new("corrupt-windivert-preflight");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.clear_calls();
    host.fail_preflight("windivert.json is corrupt");

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a corrupt WinDivert record must fail the preflight");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    let calls = host.calls();
    assert!(!calls.iter().any(|call| call == "delete"), "{calls:?}");
    assert!(
        !calls.iter().any(|call| call == "unregister_event_log"),
        "{calls:?}"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
    assert!(host.event_log_registered());

    host.clear_preflight();
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the repaired record makes the uninstall retryable");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_accepts_a_case_only_service_binary_rename() {
    let fixture = Fixture::new("case-only-service-binary");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    let binary = fixture.install_root().join(SERVICE_BINARY_FILE);
    let upper = fixture
        .install_root()
        .join(SERVICE_BINARY_FILE.to_ascii_uppercase());
    std::fs::rename(&binary, &upper).expect("case-only rename");

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the case-only service binary belongs to this install");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_accepts_a_case_only_log_directory_rename() {
    let fixture = Fixture::new("case-only-logs");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    std::fs::create_dir(fixture.data_root().join("LOGS")).expect("case-only logs directory");

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("the case-only log directory belongs to this install");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

const TEST_STAGE_MARKER: &str = ".adpi-windivert-stage.json";
const TEST_STAGE_LOCK: &str = ".adpi-windivert-stage.lock";

fn mark_stage_owned(stage: &Path) {
    std::fs::write(
        stage.join(TEST_STAGE_MARKER),
        format!(
            "AdaptiveDPI WinDivert staging v2\npid={}\nnonce=1\n",
            std::process::id()
        ),
    )
    .expect("ownership marker");
    std::fs::write(stage.join(TEST_STAGE_LOCK), b"").expect("stage lock");
    harden_stage_for_release(stage);
}

/// Release-profile ownership hardening for staged fixtures.
///
/// The production reaper deletes a stage only when its owner is SYSTEM,
/// Administrators or TrustedInstaller and its write ACEs are restricted
/// to those principals. A plain user-owned fixture satisfies neither, so
/// in release the fixture must reproduce what a real elevated install
/// leaves behind: a restricted DACL (icacls) plus an Administrators
/// owner (Set-Acl). Both need an elevated test token (the hosted runner
/// provides one); without it this panics with an explicit prerequisite
/// message instead of silently testing nothing, mirroring the
/// access-denied loader test.
///
/// # Panics
/// Panics when the hardening prerequisite cannot be applied or proven.
#[allow(unsafe_code)]
fn harden_stage_for_release(stage: &Path) {
    if cfg!(debug_assertions) {
        return;
    }
    let wide: Vec<u16> = stage
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Contents keep their Temp-inherited DACLs, which may grant nobody in
    // an elevated token; grant SY/BA recursively first so the reaper can
    // read and delete them. The directory DACL itself is then replaced
    // exactly below (a purely inherited user ACE must not survive there).
    let grant = std::process::Command::new("icacls")
        .arg(stage)
        .args(["/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "/T"])
        .status()
        .expect("icacls runs");
    assert!(
        grant.success(),
        "prerequisite: recursive SY/BA grant via icacls failed ({grant})"
    );
    // Protected DACL with exactly SY/BA full control, applied natively.
    // icacls /inheritance:r proved runner-dependent (inherited user ACEs
    // survived on hosted runners and failed the write-ACE policy), while
    // an SDDL-built descriptor is exact. Contents keep their inherited
    // ACEs, which still let the elevated reaper read and delete them.
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    let sddl: Vec<u16> = "D:P(A;;FA;;;SY)(A;;FA;;;BA)\0".encode_utf16().collect();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated and the out-pointer is valid; the
    // returned descriptor is freed with LocalFree below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    assert!(
        ok != 0,
        "prerequisite: ConvertStringSecurityDescriptor failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: wide is NUL-terminated and descriptor is valid for the call.
    // SetFileSecurityW takes the whole descriptor (unlike
    // SetNamedSecurityInfoW, whose DACL parameter is a bare ACL pointer —
    // passing the descriptor there installs a NULL DACL instead).
    let applied = unsafe {
        windows_sys::Win32::Security::SetFileSecurityW(
            wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    let status = if applied != 0 {
        0
    } else {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(u32::MAX as i32) as u32
    };
    if !descriptor.is_null() {
        // SAFETY: descriptor was allocated by the conversion above.
        unsafe { LocalFree(descriptor.cast()) };
    }
    assert!(
        status == 0,
        "prerequisite: setting the restricted stage DACL failed (Win32 error {status})"
    );
    // Set the owner natively: the PowerShell Security module does not load
    // on every runner, and this needs no shell at all.
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, GetLengthSid, WinBuiltinAdministratorsSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    };
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_len = sid_buf.len() as u32;
    // SAFETY: sid_buf is a valid writable SECURITY_MAX_SID_SIZE buffer and
    // sid_len carries its capacity in and the needed length out.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
        )
    };
    assert!(
        ok != 0,
        "prerequisite: CreateWellKnownSid failed: {}",
        std::io::Error::last_os_error()
    );
    let expected_sid = &sid_buf[..sid_len as usize];
    // SAFETY: wide is NUL-terminated and expected_sid points at a valid SID
    // for the call duration; the remaining pointers may be null per the API.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            expected_sid.as_ptr().cast_mut().cast::<std::ffi::c_void>(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    assert!(
        status == 0,
        "prerequisite: setting the stage owner to Administrators requires an elevated test token (Win32 error {status})"
    );
    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: wide is NUL-terminated and the out-pointers are valid; the
    // returned descriptor is freed with LocalFree below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    assert!(
        status == 0 && !owner.is_null(),
        "prerequisite: reading back the stage owner failed (Win32 error {status})"
    );
    // SAFETY: owner is a valid SID inside the returned descriptor, and
    // GetLengthSid reports its readable length.
    let owner_len = unsafe { GetLengthSid(owner) } as usize;
    // SAFETY: owner points at owner_len readable SID bytes for as long as
    // the descriptor is alive (freed below, after the comparison).
    let owner_bytes: &[u8] = unsafe { std::slice::from_raw_parts(owner.cast(), owner_len) };
    let landed = owner_bytes == expected_sid;
    // SAFETY: descriptor was allocated by GetNamedSecurityInfoW.
    if !descriptor.is_null() {
        unsafe { LocalFree(descriptor.cast()) };
    }
    assert!(
        landed,
        "prerequisite: stage owner did not land as Administrators"
    );
    // A just-hardened tree can be transiently held by on-access scanning
    // (Defender on hosted runners): the lock file then cannot be opened
    // exclusively and the reaper reads the stage as active. Poll briefly
    // until the marker is readable and the lock opens exclusively, which
    // is what a settled production stage looks like; fail hard on timeout
    // instead of testing against a moving fixture.
    let lock_path = stage.join(TEST_STAGE_LOCK);
    let marker_path = stage.join(TEST_STAGE_MARKER);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let marker_readable = std::fs::read(&marker_path).is_ok();
        let lock_free = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&lock_path)
            .is_ok();
        if marker_readable && lock_free {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "prerequisite: hardened stage never settled (marker_readable={marker_readable}, lock_free={lock_free})"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn write_stage_documents(stage: &Path) {
    let root = stage.join("install-root");
    std::fs::create_dir(&root).expect("stage install root");
    std::fs::write(
        root.join(adpi_win::installer_windows::WINDIVERT_NOTICE_FILE),
        adpi_win::installer_windows::WINDIVERT_NOTICE_TEXT,
    )
    .expect("stage notice");
    std::fs::write(
        root.join(adpi_win::installer_windows::WINDIVERT_SOURCE_OFFER_FILE),
        adpi_win::installer_windows::WINDIVERT_SOURCE_OFFER_TEXT,
    )
    .expect("stage source offer");
}

#[test]
fn a_stale_stage_without_install_record_reaches_the_missing_record_error() {
    let fixture = Fixture::new("stale-stage-missing-record");
    let data_root = fixture.data_root();
    let stage = data_root.join("adpi-windivert-stage-stale");
    std::fs::create_dir_all(stage.join("package")).expect("stale stage");
    std::fs::write(stage.join("package.zip"), b"stale").expect("stale archive");
    mark_stage_owned(&stage);
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("the missing install record is still reported");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    assert!(!stage.exists(), "the known stale stage is reaped");
}

#[test]
fn a_stale_stage_with_a_corrupt_record_is_reaped_before_record_validation() {
    let fixture = Fixture::new("stale-stage-corrupt-record");
    let data_root = fixture.data_root();
    std::fs::create_dir_all(&data_root).expect("data root");
    let stage = data_root.join("adpi-windivert-stage-stale");
    std::fs::create_dir_all(&stage).expect("stale stage");
    write_stage_documents(&stage);
    mark_stage_owned(&stage);
    std::fs::write(data_root.join(INSTALL_RECORD_FILE), b"not json").expect("corrupt record");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("the corrupt install record is still reported");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    assert!(!stage.exists(), "the known stale stage is reaped");
    assert!(data_root.join(INSTALL_RECORD_FILE).is_file());
}

#[test]
fn a_nested_verifier_temp_inside_a_stale_stage_is_reaped() {
    let fixture = Fixture::new("nested-verify-temp");
    let data_root = fixture.data_root();
    let stage = data_root.join("adpi-windivert-stage-stale");
    let verifier_temp = stage.join("adpi-windivert-verify-stale");
    std::fs::create_dir_all(&verifier_temp).expect("verifier temp");
    std::fs::write(verifier_temp.join("WinDivert.dll"), b"fixture").expect("temp file");
    mark_stage_owned(&stage);
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let _ = Installer::new(&host).uninstall(&fixture.options());
    assert!(
        !stage.exists(),
        "the nested verifier temp is part of the owned stage"
    );
}

#[test]
fn an_unknown_data_root_entry_survives_stale_stage_reaping() {
    let fixture = Fixture::new("stale-stage-foreign");
    let data_root = fixture.data_root();
    let stage = data_root.join("adpi-windivert-stage-stale");
    std::fs::create_dir_all(&stage).expect("stale stage");
    mark_stage_owned(&stage);
    std::fs::write(data_root.join("Foreign.txt"), b"not ours").expect("foreign file");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let _ = Installer::new(&host).uninstall(&fixture.options());
    assert!(!data_root.join("adpi-windivert-stage-stale").exists());
    assert_eq!(
        std::fs::read(data_root.join("Foreign.txt")).expect("foreign survives"),
        b"not ours"
    );
}

#[test]
fn a_rejected_windivert_package_leaves_final_roots_and_service_untouched() {
    let fixture = Fixture::new("prepare-rejected");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    host.fail_prepare("package signature mismatch");

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("a rejected package must fail before final writes");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
    assert!(!fixture.install_root().join(SERVICE_BINARY_FILE).exists());
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("create:")
            || call.starts_with("prepare_")
            || call.starts_with("write_owner_sid")
            || call.starts_with("register_event_log:")
            || call == "stop"
            || call == "delete"),
        "a rejected package must not touch final state: {calls:?}"
    );
}

#[test]
fn install_reaps_a_stale_stage_in_the_staging_parent() {
    let fixture = Fixture::new("install-stale-stage");
    let staging_parent = fixture.options().program_data_dir;
    let stage = staging_parent.join("adpi-windivert-stage-stale");
    std::fs::create_dir_all(stage.join("package")).expect("stale stage");
    std::fs::write(stage.join("package.zip"), b"stale").expect("stale archive");
    mark_stage_owned(&stage);
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    Installer::new(&host)
        .install(&fixture.options())
        .expect("a known stale stage does not block install");

    assert!(!stage.exists(), "the stale stage is reaped");
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
}

#[test]
fn install_refuses_unknown_stale_stage_content_without_deleting_it() {
    let fixture = Fixture::new("install-stale-unknown");
    let data_root = fixture.data_root();
    let stage = data_root.join("adpi-windivert-stage-stale");
    std::fs::create_dir_all(&stage).expect("stale stage");
    std::fs::write(stage.join("Foreign.txt"), b"not ours").expect("foreign file");
    mark_stage_owned(&stage);
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    let error = Installer::new(&host)
        .install(&fixture.options())
        .expect_err("the existing data root still blocks a fresh install");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert_eq!(
        std::fs::read(stage.join("Foreign.txt")).expect("foreign file survives"),
        b"not ours"
    );
    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().join(INSTALL_RECORD_FILE).exists());
}

#[test]
fn install_continues_when_the_staging_parent_has_a_foreign_stage() {
    let fixture = Fixture::new("install-foreign-parent-stage");
    let foreign = fixture
        .options()
        .program_data_dir
        .join("adpi-windivert-stage-foreign");
    std::fs::create_dir_all(&foreign).expect("foreign stage");
    std::fs::write(foreign.join("Foreign.txt"), b"not ours").expect("foreign file");
    let host = FakeHost::new(true, ServiceState::NotInstalled);

    Installer::new(&host)
        .install(&fixture.options())
        .expect("a foreign stage in the staging parent is skipped");

    assert_eq!(
        std::fs::read(foreign.join("Foreign.txt")).expect("foreign file survives"),
        b"not ours"
    );
    assert!(fixture.install_root().join(SERVICE_BINARY_FILE).is_file());
    assert!(fixture.data_root().join(INSTALL_RECORD_FILE).is_file());
}

#[test]
fn a_file_that_becomes_foreign_after_preflight_is_reported_and_retained() {
    let fixture = Fixture::new("preserved-diverges-up");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.set_preserved(&[]);
    host.set_apply_preserved(&["Foreign.dll"]);
    host.clear_calls();

    let report = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall reports the file preserved during apply");

    assert_eq!(report.preserved_files, vec!["Foreign.dll".to_owned()]);
    assert!(
        fixture.data_root().join(INSTALL_RECORD_FILE).is_file(),
        "a preserved payload keeps the record for a retry"
    );
}

#[test]
fn a_file_that_disappears_after_preflight_is_not_reported_as_preserved() {
    let fixture = Fixture::new("preserved-diverges-down");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.set_preserved(&["Foreign.dll"]);
    host.set_apply_preserved(&[]);
    host.clear_calls();

    let report = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("uninstall reports the actual apply result");

    assert!(
        report.preserved_files.is_empty(),
        "preflight must not resurrect a vanished preserved file: {:?}",
        report.preserved_files
    );
    assert!(!fixture.data_root().exists());
}

#[test]
fn uninstall_removes_updater_leftovers_in_the_install_root() {
    let fixture = Fixture::new("uninstall-updater-leftovers");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    let root = fixture.install_root();
    // A successful update writes the rest of the release payload into the
    // install root too; leaving any of it behind would keep the root alive.
    for name in adpi_config::UPDATE_PAYLOAD_FILES {
        if name != "adpi-service.exe" {
            std::fs::write(root.join(name), b"payload").expect("payload file is written");
        }
    }
    std::fs::write(root.join("install.json"), b"{\"version\":\"1.0.0\"}")
        .expect("updater state is written");
    std::fs::write(root.join(".update.lock"), b"lock").expect("update lock is written");
    std::fs::write(root.join("adpi-service.exe.4242.7.tmp"), b"tmp")
        .expect("update temporary is written");
    std::fs::write(root.join(".adpi-service.exe.4242.7.old"), b"old image")
        .expect("renamed self image is written");
    let backup = root.join(".update-backup").join("1.0.0");
    std::fs::create_dir_all(&backup).expect("backup version directory");
    std::fs::write(backup.join("adpi-service.exe"), b"old").expect("backup copy");
    let staging = root.join(".update-staging").join("attempt-1");
    std::fs::create_dir_all(&staging).expect("staging attempt directory");
    std::fs::write(staging.join("staged.json"), b"{}").expect("staged manifest");

    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("updater leftovers do not block uninstall");

    assert!(!fixture.install_root().exists());
    assert!(!fixture.data_root().exists());
}

#[cfg(windows)]
#[test]
fn uninstall_refuses_while_an_updater_holds_the_lock() {
    let fixture = Fixture::new("uninstall-updater-locked");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    host.clear_calls();
    let lock_path = fixture.install_root().join(".update.lock");
    // The real updater owns the lock by the file's existence and records its
    // pid; it keeps no open handle. The holder must be another live process,
    // not this one.
    let mut holder = std::process::Command::new("cmd")
        .args(["/c", "ping -n 30 127.0.0.1 > NUL"])
        .spawn()
        .expect("a holder process starts");
    std::fs::write(&lock_path, format!("pid={}\n", holder.id())).expect("lock file is written");

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a live updater lock refuses");

    assert!(matches!(error, ServiceControlError::Io(_)), "{error:?}");
    assert!(fixture.install_root().exists(), "nothing is removed");
    assert!(fixture.data_root().exists(), "the record survives");
    let calls = host.calls();
    assert!(
        !calls.iter().any(|call| call == "stop" || call == "delete"),
        "no service mutation before the refusal: {calls:?}"
    );

    let _ = holder.kill();
    let _ = holder.wait();
    // A lock left by a crash names no live process and must not block.
    std::fs::write(&lock_path, b"pid=not-a-pid\n").expect("stale lock is written");
    Installer::new(&host)
        .uninstall(&fixture.options())
        .expect("a stale lock does not block");
    assert!(!fixture.install_root().exists());
}

#[test]
fn uninstall_rejects_an_updater_lookalike() {
    let fixture = Fixture::new("uninstall-updater-lookalike");
    let host = FakeHost::new(true, ServiceState::NotInstalled);
    install_ok(&fixture, &host);
    let lookalike = fixture.install_root().join(".update-backup-evil");
    std::fs::write(&lookalike, b"not ours").expect("lookalike is written");

    let error = Installer::new(&host)
        .uninstall(&fixture.options())
        .expect_err("a near miss is still foreign");

    assert!(
        matches!(error, ServiceControlError::InstallRecord(_)),
        "{error:?}"
    );
    assert!(lookalike.exists(), "the foreign file survives");
}
