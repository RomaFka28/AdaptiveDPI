use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(feature = "live-mode")]
use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
#[cfg(feature = "live-mode")]
use crate::controller::{ControllerIdentity, ControllerSource};
#[cfg(feature = "live-mode")]
use crate::evidence::{Outcome, StagingFactory, EVIDENCE_FINAL_FILE, EVIDENCE_PENDING_FILE};
use crate::hash::FileHasher;
use crate::orchestrator::{
    preflight_document, run_preflight, validated_install_paths, ElevationCheck, InstallRecordCheck,
    InstallRoots, PreflightError, ResidualEntries, VerifierCheck,
};
#[cfg(feature = "live-mode")]
use crate::orchestrator::{run_live, run_live_for_test, LiveError, Ports};
#[cfg(feature = "live-mode")]
use crate::orchestrator::{TimeSource, WallClock};
#[cfg(feature = "live-mode")]
use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::spec::{Mode, WindowSpec};
#[cfg(feature = "live-mode")]
use crate::state::{RestoreAction, RestoreOutcome, StateRestorer};
use crate::state::{ServiceObservation, StateReader, WindivertState};
#[cfg(feature = "live-mode")]
use crate::status::{
    StatusAttempt, StatusPoll, StatusSampler, StatusSnapshot, STATUS_STATE_RUNNING,
};
use crate::text::display_path;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NONCE: &str = "00112233445566778899aabbccddeeff";

static NEXT: AtomicU64 = AtomicU64::new(0);

struct FixedHasher(&'static str);

impl FileHasher for FixedHasher {
    fn sha256_file(&self, _path: &Path) -> Result<String, String> {
        Ok(self.0.to_owned())
    }
}

#[cfg(feature = "live-mode")]
struct PanicHasher;

#[cfg(feature = "live-mode")]
impl FileHasher for PanicHasher {
    fn sha256_file(&self, _path: &Path) -> Result<String, String> {
        panic!("preflight must not hash in this test")
    }
}

struct SequenceState {
    states: RefCell<VecDeque<Result<WindivertState, String>>>,
}

impl SequenceState {
    fn running(times: usize) -> Self {
        Self {
            states: RefCell::new(
                (0..times)
                    .map(|_| Ok(WindivertState::Running))
                    .collect::<VecDeque<_>>(),
            ),
        }
    }

    fn from(states: Vec<Result<WindivertState, String>>) -> Self {
        Self {
            states: RefCell::new(states.into()),
        }
    }
}

impl StateReader for SequenceState {
    fn read(&self) -> Result<ServiceObservation, String> {
        let state = self
            .states
            .borrow_mut()
            .pop_front()
            .unwrap_or(Ok(WindivertState::Running))?;
        // A passing window journals the start type and image path at
        // pre-window/after-install/restore; the fake must carry the same
        // read-only identity the production SCM reader returns, including
        // the absent case (`ServiceObservation::new(Absent)`: unknown
        // start type and no image path, exactly as `ScmStateReader`
        // reports a missing service).
        if state == WindivertState::Absent {
            return Ok(ServiceObservation::new(WindivertState::Absent));
        }
        Ok(ServiceObservation {
            state,
            start_type: crate::state::ServiceStartType::System,
            image_path: Some("C:\\\\Windows\\\\System32\\\\drivers\\\\WinDivert64.sys".to_owned()),
            raw_start_type: Some(1),
        })
    }
}

/// A read-only fake that always reports an absent AdaptiveDPI service.
struct AbsentState;

impl StateReader for AbsentState {
    fn read(&self) -> Result<ServiceObservation, String> {
        Ok(ServiceObservation::new(WindivertState::Absent))
    }
}

const ABSENT_STATE: AbsentState = AbsentState;

#[cfg(feature = "live-mode")]
struct PanicState;

#[cfg(feature = "live-mode")]
impl StateReader for PanicState {
    fn read(&self) -> Result<ServiceObservation, String> {
        panic!("live must check elevation before reading state")
    }
}

struct FakeElevation(bool);

impl ElevationCheck for FakeElevation {
    fn is_elevated(&self) -> Result<bool, String> {
        Ok(self.0)
    }
}

struct FakeRecord(bool);

impl InstallRecordCheck for FakeRecord {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(self.0)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Ok(InstallRoots::default())
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries::default())
    }
}

struct FailingRecord;

impl InstallRecordCheck for FailingRecord {
    fn is_installed(&self) -> Result<bool, String> {
        Err("the install record cannot be inspected".to_owned())
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Err("the product root cannot be inspected".to_owned())
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Err("the product root cannot be listed".to_owned())
    }
}

/// Residue left without `install.json`; a fake record alone cannot
/// express this readiness input.
struct FakeRoots(InstallRoots);

impl InstallRecordCheck for FakeRoots {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(false)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Ok(self.0)
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries::default())
    }
}

struct FailingRoots;

impl InstallRecordCheck for FailingRoots {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(false)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Err("the product root cannot be inspected".to_owned())
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Err("the product root cannot be listed".to_owned())
    }
}

const NO_RECORD: FakeRecord = FakeRecord(false);
const WITH_RECORD: FakeRecord = FakeRecord(true);
#[cfg(feature = "live-mode")]
const WALL_CLOCK: WallClock = WallClock;

/// Restorer that reports the service already matching the journal.
///
/// Most transition tests inject an unchanged baseline; the restore gate is
/// covered by its own doubles below.
#[cfg(feature = "live-mode")]
struct NoopRestorer;

#[cfg(feature = "live-mode")]
impl StateRestorer for NoopRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: baseline.clone(),
            after: baseline.clone(),
            attempts: 0,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
const RESTORER: NoopRestorer = NoopRestorer;

/// Controller source that reports the staged test identity.
///
/// The manifest commit equals the `spec()` commit so the attestation
/// gate passes; mismatch cases use their own doubles below.
#[cfg(feature = "live-mode")]
struct StubController;

#[cfg(feature = "live-mode")]
impl ControllerSource for StubController {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        Ok(ControllerIdentity {
            path: r"C:\Staging\adpi-window.exe".to_owned(),
            sha256: HASH.to_owned(),
            manifest_sha256: OTHER_HASH.to_owned(),
            manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            manifest_cli_sha256: HASH.to_owned(),
            manifest_binary_sha256: HASH.to_owned(),
        })
    }
}

#[cfg(feature = "live-mode")]
const STUB_CONTROLLER: StubController = StubController;

/// Restorer that refuses because the foreign service no longer matches
/// the journal (the phase-2 foreign-state mismatch case).
#[cfg(feature = "live-mode")]
struct RefusingRestorer;

#[cfg(feature = "live-mode")]
impl StateRestorer for RefusingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        let mut stopped = baseline.clone();
        stopped.state = WindivertState::NotRunning;
        let after = ServiceObservation::new(WindivertState::Absent);
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::Refused,
            before: stopped,
            after,
            attempts: 0,
            error: Some("the journaled service is no longer registered".to_owned()),
        })
    }
}

#[cfg(feature = "live-mode")]
const REFUSING_RESTORER: RefusingRestorer = RefusingRestorer;

/// Restorer that verified-deletes a window-created service for an Absent
/// baseline, mirroring the production `ScmRestorer` delete path: the
/// pre-window journal is Absent, the window-created service is present
/// before cleanup and gone after it.
#[cfg(feature = "live-mode")]
struct DeletingRestorer;

#[cfg(feature = "live-mode")]
impl StateRestorer for DeletingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        assert_eq!(baseline.state, WindivertState::Absent);
        // Production deletes on the first (pre-uninstall) call and then
        // observes the journaled baseline; a second Delete would hide a
        // record that failed to survive the post-uninstall observation.
        let first = DELETING_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        if !first {
            return Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            });
        }
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::Delete,
            before: ServiceObservation {
                state: WindivertState::Running,
                start_type: crate::state::ServiceStartType::Manual,
                image_path: Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned()),
                raw_start_type: Some(3),
            },
            after: baseline.clone(),
            attempts: 1,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
static DELETING_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "live-mode")]
const DELETING_RESTORER: DeletingRestorer = DeletingRestorer;

/// Restorer whose first (pre-uninstall) call fails to unload the driver and
/// whose second observes the journaled baseline: the failure must survive
/// into the outcome instead of being erased by the later no-op.
#[cfg(feature = "live-mode")]
struct CleanupFailingRestorer;

#[cfg(feature = "live-mode")]
impl StateRestorer for CleanupFailingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        assert_eq!(baseline.state, WindivertState::Absent);
        let first = CLEANUP_FAILING_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        if first {
            return Err("service control manager refused to stop the driver".to_owned());
        }
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: baseline.clone(),
            after: baseline.clone(),
            attempts: 0,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
static CLEANUP_FAILING_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Restorer that reports `Failed` although the observation equals the
/// baseline: the window must fail on its own instead of leaving it to
/// evidence validation.
#[cfg(feature = "live-mode")]
struct FailedRestorer;

#[cfg(feature = "live-mode")]
impl StateRestorer for FailedRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        let first = FAILED_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        if !first {
            return Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::None,
                before: baseline.clone(),
                after: baseline.clone(),
                attempts: 0,
                error: None,
            });
        }
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::Failed,
            before: ServiceObservation {
                state: WindivertState::Running,
                start_type: crate::state::ServiceStartType::Manual,
                image_path: Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned()),
                raw_start_type: Some(3),
            },
            after: baseline.clone(),
            attempts: 1,
            error: Some("the stop request failed".to_owned()),
        })
    }
}

#[cfg(feature = "live-mode")]
static FAILED_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Set once the uninstall step runs, so the ordering restorer can prove
/// that the cleanup restore happened earlier.
#[cfg(feature = "live-mode")]
static UNINSTALL_SEEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "live-mode")]
struct OrderWatchingCli {
    inner: FakeCli,
}

#[cfg(feature = "live-mode")]
impl CliRunner for OrderWatchingCli {
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
        if step == CliStep::Uninstall {
            UNINSTALL_SEEN.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.run(step, timeout)
    }
}

/// First restore must run before uninstall; the second observation runs
/// after it and is not checked.
#[cfg(feature = "live-mode")]
struct OrderAssertingRestorer;

#[cfg(feature = "live-mode")]
static ORDER_RESTORE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "live-mode")]
impl StateRestorer for OrderAssertingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        let call = ORDER_RESTORE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if call == 0 {
            assert!(
                !UNINSTALL_SEEN.load(std::sync::atomic::Ordering::SeqCst),
                "the cleanup restore must run before uninstall"
            );
            return Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::Delete,
                before: ServiceObservation {
                    state: WindivertState::Running,
                    start_type: crate::state::ServiceStartType::Manual,
                    image_path: Some(r"C:\Program Files\AdaptiveDPI\WinDivert64.sys".to_owned()),
                    raw_start_type: Some(3),
                },
                after: baseline.clone(),
                attempts: 1,
                error: None,
            });
        }
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: baseline.clone(),
            after: baseline.clone(),
            attempts: 0,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
const FAILED_RESTORER: FailedRestorer = FailedRestorer;

#[cfg(feature = "live-mode")]
const ORDER_ASSERTING_RESTORER: OrderAssertingRestorer = OrderAssertingRestorer;

/// Counts how many times a restorer was asked to act, without touching
/// anything. Used to prove the pre-uninstall guard.
#[cfg(feature = "live-mode")]
struct CountingRestorer;

#[cfg(feature = "live-mode")]
static COUNTING_RESTORER_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "live-mode")]
impl StateRestorer for CountingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        COUNTING_RESTORER_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: baseline.clone(),
            after: baseline.clone(),
            attempts: 0,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
const COUNTING_RESTORER: CountingRestorer = CountingRestorer;

/// Scripted install-record/roots fake for the post-install residue check.
///
/// Each queue is consumed in call order (preflight, the residue inspection
/// after a failed install, then the post-cleanup observation). An exhausted
/// queue reads as "no record" / "no roots".
#[cfg(feature = "live-mode")]
struct SequenceRecord {
    installed: RefCell<VecDeque<Result<bool, String>>>,
    roots: RefCell<VecDeque<Result<InstallRoots, String>>>,
}

#[cfg(feature = "live-mode")]
impl SequenceRecord {
    fn new(installed: Vec<Result<bool, String>>, roots: Vec<Result<InstallRoots, String>>) -> Self {
        Self {
            installed: RefCell::new(installed.into()),
            roots: RefCell::new(roots.into()),
        }
    }
}

#[cfg(feature = "live-mode")]
impl InstallRecordCheck for SequenceRecord {
    fn is_installed(&self) -> Result<bool, String> {
        self.installed
            .borrow_mut()
            .pop_front()
            .unwrap_or(Ok(false))
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        self.roots
            .borrow_mut()
            .pop_front()
            .unwrap_or(Ok(InstallRoots::default()))
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries::default())
    }
}

/// Restorer counting its own calls in an instance cell, so parallel tests
/// cannot skew each other's counts through a shared static.
#[cfg(feature = "live-mode")]
struct LocalCountingRestorer {
    calls: RefCell<usize>,
}

#[cfg(feature = "live-mode")]
impl LocalCountingRestorer {
    fn calls(&self) -> usize {
        *self.calls.borrow()
    }
}

#[cfg(feature = "live-mode")]
impl StateRestorer for LocalCountingRestorer {
    fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
        *self.calls.borrow_mut() += 1;
        Ok(RestoreOutcome {
            service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::None,
            before: baseline.clone(),
            after: baseline.clone(),
            attempts: 0,
            error: None,
        })
    }
}

#[cfg(feature = "live-mode")]
const CLEANUP_FAILING_RESTORER: CleanupFailingRestorer = CleanupFailingRestorer;

/// Controller source whose manifest names a different commit than the
/// attested one: the window must refuse before any side effect.
#[cfg(feature = "live-mode")]
struct WrongCommitController;

#[cfg(feature = "live-mode")]
impl ControllerSource for WrongCommitController {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        Ok(ControllerIdentity {
            path: r"C:\Staging\adpi-window.exe".to_owned(),
            sha256: HASH.to_owned(),
            manifest_sha256: OTHER_HASH.to_owned(),
            manifest_commit: "ffffffffffffffffffffffffffffffffffffffff".to_owned(),
            manifest_cli_sha256: HASH.to_owned(),
            manifest_binary_sha256: HASH.to_owned(),
        })
    }
}

#[cfg(feature = "live-mode")]
struct FakeCli {
    calls: RefCell<Vec<CliStep>>,
    fail_at: Option<CliStep>,
    timeout_at: Option<CliStep>,
    corrupt_install: bool,
    already_installed: bool,
    ok_but_already_installed: bool,
    uninstall_preserved: Vec<String>,
}

#[cfg(feature = "live-mode")]
const ALREADY_INSTALLED_JSON: &str =
    "{\"status\":\"error\",\"code\":\"already_installed\",\"message\":\"service already installed\"}";

const INSTALL_JSON: &str =
    "{\"status\":\"installed\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"state\":\"stopped\"}";

#[cfg(feature = "live-mode")]
impl FakeCli {
    fn ok() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: None,
            corrupt_install: false,
            already_installed: false,
            ok_but_already_installed: false,
            uninstall_preserved: Vec::new(),
        }
    }

    fn failing(step: CliStep) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: Some(step),
            timeout_at: None,
            corrupt_install: false,
            already_installed: false,
            ok_but_already_installed: false,
            uninstall_preserved: Vec::new(),
        }
    }

    fn timeout_at(step: CliStep) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: Some(step),
            corrupt_install: false,
            already_installed: false,
            ok_but_already_installed: false,
            uninstall_preserved: Vec::new(),
        }
    }

    fn corrupt_install_report() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: None,
            corrupt_install: true,
            already_installed: false,
            ok_but_already_installed: false,
            uninstall_preserved: Vec::new(),
        }
    }

    fn already_installed() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: None,
            corrupt_install: false,
            already_installed: true,
            ok_but_already_installed: false,
            uninstall_preserved: Vec::new(),
        }
    }

    fn ok_but_already_installed() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: None,
            corrupt_install: false,
            already_installed: false,
            ok_but_already_installed: true,
            uninstall_preserved: Vec::new(),
        }
    }

    fn preserving(preserved: Vec<String>) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail_at: None,
            timeout_at: None,
            corrupt_install: false,
            already_installed: false,
            ok_but_already_installed: false,
            uninstall_preserved: preserved,
        }
    }

    fn calls(&self) -> Vec<CliStep> {
        self.calls.borrow().clone()
    }
}

#[cfg(feature = "live-mode")]
impl CliRunner for FakeCli {
    fn run(&self, step: CliStep, _timeout: Duration) -> Result<CliOutcome, CliError> {
        self.calls.borrow_mut().push(step);
        if self.fail_at == Some(step) {
            return Err(CliError {
                step,
                message: "fake failure".to_owned(),
                timed_out: false,
                exit_code: Some(1),
                wall_ms: 1,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        if self.timeout_at == Some(step) {
            return Err(CliError {
                step,
                message: "fake timeout; the job was terminated".to_owned(),
                timed_out: true,
                exit_code: None,
                wall_ms: 30_000,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        if step == CliStep::Install && self.already_installed {
            // Like the real CLI: the error document goes to stderr with
            // exit 1, and stdout stays empty.
            return Err(CliError {
                step,
                message: "already installed".to_owned(),
                timed_out: false,
                exit_code: Some(1),
                wall_ms: 1,
                stdout: String::new(),
                stderr: ALREADY_INSTALLED_JSON.to_owned(),
            });
        }
        let stdout = match step {
            CliStep::Install => {
                if self.corrupt_install {
                    "not json".to_owned()
                } else if self.ok_but_already_installed {
                    "{\"status\":\"already_installed\"}".to_owned()
                } else {
                    INSTALL_JSON.to_owned()
                }
            }
            // The real CLI answers each lifecycle command with one
            // machine-readable document; the fake follows that contract.
            CliStep::Start => "{\"status\":\"ok\",\"state\":\"running\"}".to_owned(),
            CliStep::Stop => "{\"status\":\"ok\",\"state\":\"stopped\"}".to_owned(),
            CliStep::Uninstall => {
                if self.uninstall_preserved.is_empty() {
                    "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
                        .to_owned()
                } else {
                    serde_json::json!({
                        "status": "uninstalled",
                        "install_root": "C:/x",
                        "data_root": "C:/y",
                        "preserved_files": self.uninstall_preserved,
                    })
                    .to_string()
                }
            }
            CliStep::Status => String::new(),
        };
        Ok(CliOutcome {
            exit_code: 0,
            wall_ms: 1,
            stdout,
            stderr: String::new(),
        })
    }
}

/// Scripted pipeline status sampler.
///
/// Tests queue poll/sample responses; an unattached poll response is
/// skipped like the production sampler skips it, so a script of several
/// unattached documents proves the bounded poll waits for attachment.
/// One attempt-level scripted poll: journaled attempts plus the batch result.
#[cfg(feature = "live-mode")]
type ScriptedPoll = (Vec<StatusAttempt>, Result<StatusSnapshot, String>);

#[cfg(feature = "live-mode")]
struct FakeStatus {
    polls: RefCell<VecDeque<Result<StatusSnapshot, String>>>,
    singles: RefCell<VecDeque<Result<StatusSnapshot, String>>>,
    poll_calls: RefCell<u32>,
    single_calls: RefCell<u32>,
    raw_polls: RefCell<VecDeque<ScriptedPoll>>,
}

#[cfg(feature = "live-mode")]
impl FakeStatus {
    fn attached(spec: &WindowSpec) -> Self {
        // The real document only carries touched counters
        // (`pipeline.direct`, `pipeline.packets`); absent keys read as
        // zero, so `injected` is deliberately left out here.
        let mut before = matching_doc(spec);
        before.counters.insert("pipeline.direct".to_owned(), 9);
        before.counters.insert("pipeline.packets".to_owned(), 11);
        let mut after = before.clone();
        after.counters.insert("pipeline.direct".to_owned(), 14);
        after.counters.insert("pipeline.packets".to_owned(), 12);
        Self {
            polls: RefCell::new(vec![Ok(before)].into()),
            singles: RefCell::new(vec![Ok(after)].into()),
            poll_calls: RefCell::new(0),
            single_calls: RefCell::new(0),
            raw_polls: RefCell::new(VecDeque::new()),
        }
    }

    fn scripted(
        polls: Vec<Result<StatusSnapshot, String>>,
        singles: Vec<Result<StatusSnapshot, String>>,
    ) -> Self {
        Self {
            polls: RefCell::new(polls.into()),
            singles: RefCell::new(singles.into()),
            poll_calls: RefCell::new(0),
            single_calls: RefCell::new(0),
            raw_polls: RefCell::new(VecDeque::new()),
        }
    }

    /// A poll scripted at the attempt level: the queued attempts are
    /// journaled verbatim (including a non-zero superseded retry) and the
    /// paired result decides the batch, so a retry-then-attached poll is
    /// scriptable without changing the document-level scripted poll.
    fn scripted_raw(
        polls: Vec<(Vec<StatusAttempt>, Result<StatusSnapshot, String>)>,
        singles: Vec<Result<StatusSnapshot, String>>,
    ) -> Self {
        Self {
            polls: RefCell::new(VecDeque::new()),
            singles: RefCell::new(singles.into()),
            poll_calls: RefCell::new(0),
            single_calls: RefCell::new(0),
            raw_polls: RefCell::new(polls.into()),
        }
    }
}

#[cfg(feature = "live-mode")]
impl FakeStatus {
    fn attempt(document: &StatusSnapshot) -> StatusAttempt {
        StatusAttempt {
            exit_code: Some(0),
            wall_ms: 1,
            stdout: serde_json::to_string(document).unwrap_or_default(),
            stderr: String::new(),
        }
    }

    fn failed_attempt(message: &str) -> StatusAttempt {
        StatusAttempt {
            exit_code: Some(1),
            wall_ms: 1,
            stdout: String::new(),
            stderr: message.to_owned(),
        }
    }
}

#[cfg(feature = "live-mode")]
impl StatusSampler for FakeStatus {
    fn poll_until_attached(
        &self,
        _timeout: Duration,
        attempts: &mut Vec<StatusAttempt>,
    ) -> Result<StatusPoll, String> {
        *self.poll_calls.borrow_mut() += 1;
        if let Some((scripted, result)) = self.raw_polls.borrow_mut().pop_front() {
            let count = scripted.len() as u32;
            attempts.extend(scripted);
            return result.map(|document| StatusPoll {
                document,
                attempts: count,
            });
        }
        let mut count = 0u32;
        // Like the production sampler, the fake keeps polling past a
        // non-ready document and reports the last reason on exhaustion.
        let mut last: Option<String> = None;
        loop {
            match self.polls.borrow_mut().pop_front() {
                Some(Ok(document)) => {
                    count = count.saturating_add(1);
                    attempts.push(Self::attempt(&document));
                    if document.is_ready() {
                        return Ok(StatusPoll {
                            document,
                            attempts: count,
                        });
                    }
                    last = Some(if !document.is_attached() {
                        "pipeline is not attached".to_owned()
                    } else if document.state != STATUS_STATE_RUNNING {
                        format!("service state is '{}'; expected 'running'", document.state)
                    } else if !document.applied {
                        "pipeline reports applied=false; the pipeline is not ready".to_owned()
                    } else if document.fatal {
                        "pipeline reports a fatal failure".to_owned()
                    } else {
                        "pipeline is not ready".to_owned()
                    });
                }
                Some(Err(message)) => {
                    attempts.push(Self::failed_attempt(&message));
                    return Err(message);
                }
                None => {
                    return Err(match last {
                        Some(reason) => {
                            format!("fake status: no more scripted polls; last: {reason}")
                        }
                        None => "fake status: no more scripted polls".to_owned(),
                    });
                }
            }
        }
    }

    fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String> {
        *self.single_calls.borrow_mut() += 1;
        match self.singles.borrow_mut().pop_front() {
            Some(Ok(document)) => {
                attempts.push(Self::attempt(&document));
                if document.is_ready() {
                    Ok(document)
                } else {
                    Err("pipeline is not ready after the probe".to_owned())
                }
            }
            Some(Err(message)) => {
                attempts.push(Self::failed_attempt(&message));
                Err(message)
            }
            None => Err("fake status: no more scripted samples".to_owned()),
        }
    }
}

#[cfg(feature = "live-mode")]
fn matching_doc(spec: &WindowSpec) -> StatusSnapshot {
    StatusSnapshot {
        service: "AdaptiveDPI".to_owned(),
        state: "running".to_owned(),
        pipeline: "attached".to_owned(),
        applied: true,
        fatal: false,
        config_version: spec.config_version.unwrap_or(0),
        filter_id: spec.filter_id.clone(),
        success: 10,
        failure: 1,
        fail_open: 0,
        queue_drops: 1,
        strategy_switches: 0,
        counters: std::collections::BTreeMap::new(),
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn a_fatal_status_sample_is_rejected() {
    let spec = spec(output_dir());
    let sample = StatusSnapshot {
        service: "AdaptiveDPI".to_owned(),
        state: "running".to_owned(),
        pipeline: "attached".to_owned(),
        applied: true,
        fatal: true,
        config_version: 4,
        filter_id: Some("filter-4".to_owned()),
        success: 0,
        failure: 0,
        fail_open: 0,
        queue_drops: 0,
        strategy_switches: 0,
        counters: std::collections::BTreeMap::new(),
    };
    let message = super::verify_status_sample(&sample, &spec, "status")
        .expect("a fatal sample is not a ready service");
    assert!(message.contains("fatal"), "{message}");
}
/// Hasher that answers the pinned hash on the first read of each path and
/// a mismatch on any re-read, proving every input is re-hashed before its
/// first use: the second read of the same path must fail before any CLI
/// call runs.
#[cfg(feature = "live-mode")]
struct CountingHasher {
    reads: RefCell<Vec<PathBuf>>,
}

#[cfg(feature = "live-mode")]
impl FileHasher for CountingHasher {
    fn sha256_file(&self, path: &Path) -> Result<String, String> {
        let mut reads = self.reads.borrow_mut();
        let seen = reads.iter().any(|seen| seen == path);
        reads.push(path.to_path_buf());
        if seen {
            Ok(OTHER_HASH.to_owned())
        } else {
            Ok(HASH.to_owned())
        }
    }
}

/// Hasher that flips only the second read of the WinDivert ZIP, proving
/// the package is re-hashed immediately before the install that consumes
/// it: preflight passes, the pre-use ZIP re-hash fails, and no CLI call
/// may run.
#[cfg(feature = "live-mode")]
struct ZipFlipHasher {
    reads: RefCell<Vec<PathBuf>>,
}

#[cfg(feature = "live-mode")]
impl FileHasher for ZipFlipHasher {
    fn sha256_file(&self, path: &Path) -> Result<String, String> {
        let mut reads = self.reads.borrow_mut();
        let seen = reads.iter().any(|seen| seen == path);
        reads.push(path.to_path_buf());
        let is_zip = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("windivert.zip"));
        if seen && is_zip {
            Ok(OTHER_HASH.to_owned())
        } else {
            Ok(HASH.to_owned())
        }
    }
}

struct AcceptVerifier;

impl VerifierCheck for AcceptVerifier {
    fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
        Ok(script.to_path_buf())
    }
}

struct RejectVerifier;

impl VerifierCheck for RejectVerifier {
    fn check(&self, _script: &Path, _root: &Path) -> Result<PathBuf, String> {
        Err("the WinDivert verifier script is untrusted".to_owned())
    }
}

/// An executable in an operator-writable directory.
struct RejectProbeLocation;

impl VerifierCheck for RejectProbeLocation {
    fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
        Ok(script.to_path_buf())
    }

    fn check_probe_location(&self, probe: &Path) -> Result<PathBuf, String> {
        Err(format!(
            "{} is writable by the operator",
            display_path(probe)
        ))
    }
}

/// An archive that disagrees with the official trust anchor.
struct RejectAnchor;

impl VerifierCheck for RejectAnchor {
    fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
        Ok(script.to_path_buf())
    }

    fn check_archive_pin(&self, _zip: &Path) -> Result<(), String> {
        Err("the ZIP does not match the pinned WinDivert trust anchor".to_owned())
    }
}

#[cfg(feature = "live-mode")]
struct FakeProbe(ProbeReport);

#[cfg(feature = "live-mode")]
impl ProbeRunner for FakeProbe {
    fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
        Ok(self.0.clone())
    }
}

/// Probe runner that records each spawn so a rejected hash can prove no
/// process was started.
#[cfg(feature = "live-mode")]
struct CountingProbe {
    runs: RefCell<u32>,
}

#[cfg(feature = "live-mode")]
impl ProbeRunner for CountingProbe {
    fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
        *self.runs.borrow_mut() += 1;
        Ok(clean_probe().0)
    }
}

/// Hashes the pinned value on the first probe read (preflight) and a
/// mismatch on the second, which happens immediately before the spawn.
#[cfg(feature = "live-mode")]
struct ProbeFlipHasher {
    reads: RefCell<Vec<PathBuf>>,
}

#[cfg(feature = "live-mode")]
impl FileHasher for ProbeFlipHasher {
    fn sha256_file(&self, path: &Path) -> Result<String, String> {
        let is_probe = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("probe.exe"));
        let mut reads = self.reads.borrow_mut();
        let seen = reads.iter().any(|seen| seen == path);
        reads.push(path.to_path_buf());
        if is_probe && seen {
            Ok(OTHER_HASH.to_owned())
        } else {
            Ok(HASH.to_owned())
        }
    }
}

#[cfg(feature = "live-mode")]
struct SteppingClock {
    values: RefCell<VecDeque<u64>>,
}

#[cfg(feature = "live-mode")]
impl TimeSource for SteppingClock {
    fn unix_ms(&self) -> u64 {
        self.values.borrow_mut().pop_front().unwrap_or(1)
    }
}

// A staging factory whose pending path is a directory: every checkpoint
// write fails, but the lifecycle still has to run to completion.
#[cfg(feature = "live-mode")]
struct BlockedCheckpointStaging;

#[cfg(feature = "live-mode")]
impl StagingFactory for BlockedCheckpointStaging {
    fn open(&self, output: &Path, name: &str) -> Result<PathBuf, crate::evidence::EvidenceError> {
        let staging = PlainStaging.open(output, name)?;
        fs::create_dir(staging.join(EVIDENCE_PENDING_FILE))
            .map_err(|error| crate::evidence::EvidenceError::from(format!("{error}")))?;
        Ok(staging)
    }
}

#[cfg(feature = "live-mode")]
struct PlainStaging;

#[cfg(feature = "live-mode")]
impl StagingFactory for PlainStaging {
    fn open(&self, output: &Path, name: &str) -> Result<PathBuf, crate::evidence::EvidenceError> {
        match fs::symlink_metadata(output) {
            Ok(_) => return Err(crate::evidence::EvidenceError::from("output exists")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(output)
                    .map_err(|error| crate::evidence::EvidenceError::from(format!("{error}")))?;
            }
            Err(error) => {
                return Err(crate::evidence::EvidenceError::from(format!("{error}")));
            }
        }
        let staging = output.join(name);
        fs::create_dir(&staging)
            .map_err(|error| crate::evidence::EvidenceError::from(format!("{error}")))?;
        Ok(staging)
    }
}

fn input_tree() -> PathBuf {
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("adpi-window-input-{}-{unique}", std::process::id()));
    fs::create_dir_all(&dir).expect("input tree");
    for name in [
        "adpi-service.exe",
        "WinDivert.zip",
        "probe.exe",
        "adpi-cli.exe",
        "verify-windivert-package.ps1",
    ] {
        fs::write(dir.join(name), b"fake input").expect("fake input file");
    }
    // Preflight parses and validates the same three documents the CLI
    // install copies, so fixtures must be real shipped configs.
    fs::write(
        dir.join("service.toml"),
        include_str!("../../../../config/service.toml"),
    )
    .expect("service config");
    fs::write(
        dir.join("domains.toml"),
        include_str!("../../../../config/domains.toml"),
    )
    .expect("domains config");
    fs::write(
        dir.join("strategies.toml"),
        include_str!("../../../../config/strategies.toml"),
    )
    .expect("strategies config");
    dir
}

fn spec(output: PathBuf) -> WindowSpec {
    let inputs = input_tree();
    WindowSpec {
        mode: Mode::Live,
        window_id: "window-9".to_owned(),
        commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        binary: inputs.join("adpi-service.exe"),
        binary_sha256: HASH.to_owned(),
        windivert_zip: inputs.join("WinDivert.zip"),
        windivert_zip_sha256: HASH.to_owned(),
        output_dir: output,
        probe: inputs.join("probe.exe"),
        probe_sha256: HASH.to_owned(),
        probe_args: vec![
            "--proto".to_owned(),
            "=https".to_owned(),
            "https://example.com".to_owned(),
        ],
        windivert_verifier: inputs.join("verify-windivert-package.ps1"),
        windivert_verifier_root: inputs.clone(),
        probe_timeout: Duration::from_secs(5),
        cli: inputs.join("adpi-cli.exe"),
        cli_sha256: HASH.to_owned(),
        command_timeout: Duration::from_secs(30),
        config_version: Some(4),
        filter_id: Some("filter-4".to_owned()),
        nonce: Some(NONCE.to_owned()),
    }
}

fn output_dir() -> PathBuf {
    let unique = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("adpi-window-orch-{}-{unique}", std::process::id()))
}

#[test]
fn unprotected_probe_blocks_preflight() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(false),
        &RejectProbeLocation,
        &NO_RECORD,
    )
    .expect_err("an operator-writable probe must block preflight");
    assert!(
        matches!(error, PreflightError::ProbeLocation(_)),
        "{error:?}"
    );
    assert!(!spec.output_dir.exists());
}

#[test]
fn official_trust_anchor_is_checked_in_preflight() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(false),
        &RejectAnchor,
        &NO_RECORD,
    )
    .expect_err("the operator pin alone must not establish package trust");
    assert!(matches!(error, PreflightError::TrustAnchor(_)), "{error:?}");
}

#[test]
fn invalid_install_config_blocks_preflight() {
    let spec = spec(output_dir());
    fs::write(
        spec.windivert_verifier_root.join("service.toml"),
        "this is not TOML",
    )
    .expect("corrupt config");
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(false),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("invalid configs must block preflight");
    assert!(
        matches!(error, PreflightError::InstallSource(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("cannot be loaded"), "{error}");
}

#[cfg(feature = "live-mode")]
fn clean_probe() -> FakeProbe {
    FakeProbe(ProbeReport {
        exit_code: Some(0),
        timed_out: false,
        killed: false,
        leftover_processes_terminated: 0,
        active_processes_at_close: 0,
        total_processes: 1,
        wall_ms: 10,
    })
}

#[test]
fn preflight_reports_elevation_without_requiring_it() {
    // Elevation is a reported input, not a readiness condition: the same
    // machine is ready with or without an elevated token, and the
    // document carries the observed value either way.
    for elevated in [false, true] {
        let spec = spec(output_dir());
        let elevation = FakeElevation(elevated);
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &elevation,
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect("preflight");
        assert_eq!(report.elevated, elevated);
        assert!(report.ready, "{:?}", report.not_ready_reason);
        assert_eq!(report.windivert.state, WindivertState::Running);
        assert!(!report.pre_existing_install);
        let document = preflight_document(&spec, &report);
        assert_eq!(document["elevated"], elevated);
        assert_eq!(document["ready"], true);
        assert!(!spec.output_dir.exists());
    }
}

/// The preflight elevation input goes through the real read-only
/// `CheckTokenMembership` port: the probe succeeds without admin rights
/// and the document carries a real boolean. The value itself depends on
/// the developer shell, so only the round-trip is asserted.
#[cfg(windows)]
#[test]
fn preflight_uses_the_real_elevation_port() {
    let spec = spec(output_dir());
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &crate::elevation::TokenElevation,
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect("preflight");
    let document = preflight_document(&spec, &report);
    assert!(document["elevated"].is_boolean());
    assert_eq!(document["elevated"], report.elevated);
    assert!(!spec.output_dir.exists());
}

#[test]
fn preflight_reports_a_present_install_record() {
    let spec = spec(output_dir());
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &WITH_RECORD,
    )
    .expect("preflight");
    assert!(report.pre_existing_install);
    assert!(!spec.output_dir.exists());
}

#[test]
fn ready_preflight_reports_every_readiness_input() {
    let spec = spec(output_dir());
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect("preflight");
    assert!(report.ready);
    assert!(report.elevated);
    assert_eq!(report.not_ready_reason, None);
    assert!(!report.output_dir_exists);
    assert!(!report.install_root_exists);
    assert!(!report.data_root_exists);
    assert_eq!(report.adpi_service, WindivertState::Absent);
    // A foreign WinDivert driver is allowed: its config is journaled.
    assert_eq!(report.windivert.state, WindivertState::Running);

    let document = preflight_document(&spec, &report);
    assert_eq!(document["ready"], true);
    assert_eq!(document["elevated"], true);
    assert_eq!(document["pre_existing_install"], false);
    assert_eq!(document["output_dir_exists"], false);
    assert_eq!(document["install_root_exists"], false);
    assert_eq!(document["data_root_exists"], false);
    assert_eq!(document["windivert"], "running");
    assert_eq!(document["adpi_service"], "absent");
    assert!(document["not_ready_reason"].is_null());
}

#[test]
fn not_ready_when_output_dir_already_exists() {
    let output = output_dir();
    std::fs::create_dir_all(&output).expect("pre-existing output directory");
    let spec = spec(output);
    // A missing token is not a readiness reason: the report stays
    // not-ready only for the output directory.
    let elevation = FakeElevation(false);
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &elevation,
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect("preflight");
    assert!(!report.ready);
    assert!(!report.elevated);
    assert!(report.output_dir_exists);
    let reason = report.not_ready_reason.as_deref().expect("reason");
    assert!(reason.contains("output directory"), "{reason}");
    assert!(reason.contains("already exists"), "{reason}");
    assert!(!reason.contains("elevat"), "{reason}");
    let _ = std::fs::remove_dir_all(&spec.output_dir);
}

#[test]
fn not_ready_when_install_record_already_exists() {
    let spec = spec(output_dir());
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &WITH_RECORD,
    )
    .expect("preflight");
    assert!(!report.ready);
    assert!(report.pre_existing_install);
    let reason = report.not_ready_reason.as_deref().expect("reason");
    assert!(reason.contains("install record already exists"), "{reason}");
    let document = preflight_document(&spec, &report);
    assert_eq!(document["ready"], false);
    assert_eq!(document["pre_existing_install"], true);
}

#[test]
fn not_ready_when_install_root_exists_without_install_record() {
    let spec = spec(output_dir());
    let roots = FakeRoots(InstallRoots {
        install_root_exists: true,
        ..InstallRoots::default()
    });
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &roots,
    )
    .expect("preflight");
    assert!(!report.ready);
    assert!(!report.pre_existing_install);
    assert!(report.install_root_exists);
    assert!(!report.data_root_exists);
    let reason = report.not_ready_reason.as_deref().expect("reason");
    assert!(reason.contains("install root"), "{reason}");
    let document = preflight_document(&spec, &report);
    assert_eq!(document["ready"], false);
    assert_eq!(document["pre_existing_install"], false);
    assert_eq!(document["install_root_exists"], true);
}

#[test]
fn not_ready_when_data_root_exists_without_install_record() {
    let spec = spec(output_dir());
    let roots = FakeRoots(InstallRoots {
        data_root_exists: true,
        ..InstallRoots::default()
    });
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &roots,
    )
    .expect("preflight");
    assert!(!report.ready);
    assert!(!report.pre_existing_install);
    assert!(report.data_root_exists);
    let reason = report.not_ready_reason.as_deref().expect("reason");
    assert!(reason.contains("data root"), "{reason}");
    let document = preflight_document(&spec, &report);
    assert_eq!(document["data_root_exists"], true);
}

#[test]
fn unreadable_product_root_blocks_preflight() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &FailingRoots,
    )
    .expect_err("root");
    assert!(matches!(error, PreflightError::Record(_)));
    assert!(error.to_string().contains("product root"));
}

#[test]
fn missing_install_config_blocks_preflight() {
    for name in super::INSTALL_CONFIG_NAMES {
        let spec = spec(output_dir());
        fs::remove_file(spec.cli.parent().expect("cli dir").join(name)).expect("remove config");
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &ABSENT_STATE,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect_err("missing config");
        assert!(
            matches!(error, PreflightError::InstallSource(_)),
            "{name}: {error:?}"
        );
        assert!(error.to_string().contains(name), "{name}: {error}");
        assert!(error.to_string().contains("missing"), "{name}: {error}");
    }
}

#[test]
fn install_config_must_be_a_regular_file() {
    let spec = spec(output_dir());
    let path = spec.cli.parent().expect("cli dir").join("service.toml");
    fs::remove_file(&path).expect("remove config");
    fs::create_dir(&path).expect("directory config");
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("directory config");
    assert!(
        matches!(error, PreflightError::InstallSource(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("regular file"), "{error}");
    let _ = fs::remove_dir(&path);
}

#[cfg(windows)]
#[test]
fn install_config_symlink_is_rejected() {
    let spec = spec(output_dir());
    let dir = spec.cli.parent().expect("cli dir").to_path_buf();
    let link = dir.join("service.toml");
    fs::remove_file(&link).expect("remove config");
    if std::os::windows::fs::symlink_file(dir.join("domains.toml"), &link).is_err() {
        eprintln!("SKIP: symlink privilege unavailable");
        fs::write(&link, b"fake input").expect("restore config");
        return;
    }
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("symlink config");
    assert!(
        matches!(error, PreflightError::InstallSource(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("regular file"), "{error}");
    let _ = fs::remove_file(&link);
}

#[test]
fn output_dir_point_of_use_path_is_checked_before_hashes() {
    // A UNC spelling is rejected without touching the filesystem, the
    // same way the live staging creation rejects it.
    let mut unc = spec(output_dir());
    unc.output_dir = PathBuf::from(r"\\nonexistent-host\share\adpi-window-out");
    let error = run_preflight(
        &unc,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("UNC output");
    assert!(matches!(error, PreflightError::Path(_)), "{error:?}");
    assert!(
        error.to_string().contains("window output directory"),
        "{error}"
    );
}

#[test]
fn missing_output_parent_blocks_preflight() {
    let mut spec = spec(output_dir());
    spec.output_dir = output_dir().join("out");
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("missing parent");
    assert!(matches!(error, PreflightError::Path(_)), "{error:?}");
    assert!(error.to_string().contains("does not exist"), "{error}");
}

#[test]
fn not_ready_when_adpi_service_is_present() {
    for state in [WindivertState::Running, WindivertState::NotRunning] {
        let spec = spec(output_dir());
        let adpi_state = SequenceState::from(vec![Ok(state)]);
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &adpi_state,
            &FakeElevation(true),
            &AcceptVerifier,
            &NO_RECORD,
        )
        .expect("preflight");
        assert!(!report.ready);
        assert_eq!(report.adpi_service, state);
        let reason = report.not_ready_reason.as_deref().expect("reason");
        assert!(reason.contains("AdaptiveDPI service"), "{reason}");
        assert!(reason.contains(state.as_str()), "{reason}");
        assert!(reason.contains("expected absent"), "{reason}");
    }
}

#[test]
fn not_ready_reasons_are_accumulated() {
    let output = output_dir();
    std::fs::create_dir_all(&output).expect("pre-existing output directory");
    let spec = spec(output);
    let adpi_state = SequenceState::from(vec![Ok(WindivertState::Running)]);
    let report = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &adpi_state,
        &FakeElevation(true),
        &AcceptVerifier,
        &WITH_RECORD,
    )
    .expect("preflight");
    assert!(!report.ready);
    let reason = report.not_ready_reason.as_deref().expect("reason");
    assert!(reason.contains("output directory"), "{reason}");
    assert!(reason.contains("install record"), "{reason}");
    assert!(reason.contains("AdaptiveDPI service"), "{reason}");
    assert!(reason.contains("; "), "reasons must be separated: {reason}");
    let _ = std::fs::remove_dir_all(&spec.output_dir);
}

#[test]
fn unreadable_install_record_blocks_preflight() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &FailingRecord,
    )
    .expect_err("record");
    assert!(matches!(error, PreflightError::Record(_)));
    assert!(error.to_string().contains("install record"));
}

#[test]
fn preflight_reports_a_hash_mismatch_before_touching_state() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(OTHER_HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("mismatch");
    match error {
        PreflightError::Mismatch { label, .. } => assert_eq!(label, "candidate binary"),
        other => panic!("unexpected {other:?}"),
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn live_requires_elevation_before_any_side_effect() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = PanicHasher;
    let state = PanicState;
    let elevation = FakeElevation(false);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("elevation");
    assert_eq!(error, LiveError::ElevationRequired);
    assert!(!output.exists());
    assert!(cli.calls().is_empty());
}

#[cfg(feature = "live-mode")]
#[test]
fn pass_publishes_final_evidence_after_cleanup() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    let final_path = outcome.final_path.expect("final");
    assert!(final_path.exists());
    assert!(final_path.ends_with(EVIDENCE_FINAL_FILE));
    assert!(!outcome.pending_path.exists());
    assert_eq!(outcome.evidence.transitions.len(), 5);
    // Four lifecycle commands plus the before/after status samples: every
    // status invocation is journaled as a repeatable `status` command.
    assert_eq!(outcome.evidence.counters.cli_commands, 6);
    assert_eq!(outcome.evidence.counters.cli_failures, 0);
    let steps: Vec<&str> = outcome
        .evidence
        .commands
        .iter()
        .map(|command| command.step.as_str())
        .collect();
    assert_eq!(
        steps,
        vec!["install", "start", "status", "status", "stop", "uninstall"]
    );
    assert!(outcome
        .evidence
        .commands
        .iter()
        .all(|command| command.exit_code == Some(0)));
    assert!(outcome.evidence.counters.total_processes >= 1);
    let install = outcome.evidence.install.as_ref().expect("install report");
    assert_eq!(install.install_root, "C:/x");
    assert_eq!(install.data_root, "C:/y");
    assert_eq!(install.state, "stopped");
    let before = outcome.evidence.status_before.as_ref().expect("before");
    let after = outcome.evidence.status_after.as_ref().expect("after");
    assert!(before.is_attached() && after.is_attached());
    assert_eq!(Some(before.config_version), outcome.evidence.config_version);
    assert_eq!(Some(after.config_version), outcome.evidence.config_version);
    assert_eq!(after.success, 10);
    assert_eq!(after.queue_drops, 1);
    assert!(outcome.staging_dir.exists());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn clock_step_backwards_keeps_evidence_timestamps_monotonic() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let clock = SteppingClock {
        // The clock steps backwards on every later read. Each timestamp
        // must clamp to the previous journal time, never regress.
        values: RefCell::new(
            vec![u64::MAX, u64::MAX - 5, u64::MAX - 10]
                .into_iter()
                .collect(),
        ),
    };
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &clock,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert_eq!(outcome.evidence.started_unix_ms, u64::MAX);
    assert!(outcome
        .evidence
        .transitions
        .windows(2)
        .all(|pair| pair[0].unix_ms <= pair[1].unix_ms));
    assert_eq!(outcome.evidence.finished_unix_ms, u64::MAX);
    let _ = fs::remove_dir_all(output);
}

/// A CLI runner that sabotages the pending evidence file at one step:
/// the pending path is replaced by a directory, so every later checkpoint
/// rewrite (and the final one) fails while the lifecycle still runs to
/// completion. The sabotage point decides which checkpoints fail: at
/// `Install` every post-install checkpoint fails, at `Uninstall` only the
/// after-restore and final writes fail.
#[cfg(feature = "live-mode")]
struct SabotagingCli {
    inner: FakeCli,
    pending: PathBuf,
    sabotage_at: CliStep,
    sabotaged: RefCell<bool>,
}

#[cfg(feature = "live-mode")]
impl SabotagingCli {
    fn calls(&self) -> Vec<CliStep> {
        self.inner.calls()
    }
}

#[cfg(feature = "live-mode")]
impl CliRunner for SabotagingCli {
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
        if step == self.sabotage_at && !*self.sabotaged.borrow() {
            *self.sabotaged.borrow_mut() = true;
            let _ = fs::remove_file(&self.pending);
            let _ = fs::create_dir(&self.pending);
        }
        self.inner.run(step, timeout)
    }
}

#[cfg(feature = "live-mode")]
fn sabotage_pending(spec: &WindowSpec) -> PathBuf {
    spec.output_dir
        .join(format!("{}-{}", spec.window_id, NONCE))
        .join(crate::evidence::EVIDENCE_PENDING_FILE)
}

/// The first checkpoint is fatal: a window with an unwritable journal
/// must not reach any hash re-check, CLI call or state transition.
#[cfg(feature = "live-mode")]
#[test]
fn initial_checkpoint_failure_aborts_before_any_side_effect() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = BlockedCheckpointStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("initial checkpoint must be fatal");
    assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
    assert!(error.to_string().contains("initial checkpoint"), "{error}");
    assert!(cli.calls().is_empty());
    let _ = fs::remove_dir_all(output);
}

/// A later checkpoint failure stays non-fatal: cleanup always runs and
/// the collected checkpoint text fails the window instead of passing it.
#[cfg(feature = "live-mode")]
#[test]
fn later_checkpoint_failure_does_not_skip_cleanup() {
    let output = output_dir();
    let spec = spec(output.clone());
    let pending = sabotage_pending(&spec);
    let cli = SabotagingCli {
        inner: FakeCli::ok(),
        pending,
        sabotage_at: CliStep::Install,
        sabotaged: RefCell::new(false),
    };
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live must finish cleanup");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("checkpoint 'after install'"), "{failure}");
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    assert_eq!(outcome.evidence.transitions.len(), 5);
    let _ = fs::remove_dir_all(output);
}

/// A failed final checkpoint is folded into the returned failure text:
/// the window reports what journaling missed, not a publish refusal for
/// "failed evidence".
#[cfg(feature = "live-mode")]
#[test]
fn final_checkpoint_failure_is_folded_into_the_outcome() {
    let output = output_dir();
    let spec = spec(output.clone());
    let pending = sabotage_pending(&spec);
    let cli = SabotagingCli {
        inner: FakeCli::ok(),
        pending,
        sabotage_at: CliStep::Uninstall,
        sabotaged: RefCell::new(false),
    };
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live must finish cleanup");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("final checkpoint"), "{failure}");
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    let _ = fs::remove_dir_all(output);
}

/// A CLI runner that observes the pending document at each side effect.
#[cfg(feature = "live-mode")]
struct PendingObservingCli {
    inner: FakeCli,
    pending: PathBuf,
    labels: RefCell<Vec<String>>,
}

#[cfg(feature = "live-mode")]
impl CliRunner for PendingObservingCli {
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
        let text = std::fs::read_to_string(&self.pending).expect("pending before side effect");
        let document: serde_json::Value = serde_json::from_str(&text).expect("pending JSON");
        self.labels
            .borrow_mut()
            .push(document["failure"].as_str().unwrap_or_default().to_owned());
        self.inner.run(step, timeout)
    }
}

/// A status sampler that also observes the pending document at each call.
#[cfg(feature = "live-mode")]
struct PendingObservingStatus {
    inner: FakeStatus,
    pending: PathBuf,
    labels: RefCell<Vec<String>>,
}

#[cfg(feature = "live-mode")]
impl PendingObservingStatus {
    fn observe(&self) {
        let text = std::fs::read_to_string(&self.pending).expect("pending before status");
        let document: serde_json::Value = serde_json::from_str(&text).expect("pending JSON");
        self.labels
            .borrow_mut()
            .push(document["failure"].as_str().unwrap_or_default().to_owned());
    }
}

#[cfg(feature = "live-mode")]
impl StatusSampler for PendingObservingStatus {
    fn poll_until_attached(
        &self,
        timeout: Duration,
        attempts: &mut Vec<StatusAttempt>,
    ) -> Result<StatusPoll, String> {
        self.observe();
        self.inner.poll_until_attached(timeout, attempts)
    }

    fn sample_once(&self, attempts: &mut Vec<StatusAttempt>) -> Result<StatusSnapshot, String> {
        self.observe();
        self.inner.sample_once(attempts)
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn pending_evidence_precedes_every_transition_and_only_rename_publishes() {
    let output = output_dir();
    let spec = spec(output);
    let pending = spec
        .output_dir
        .join(format!("{}-{}", spec.window_id, NONCE))
        .join(crate::evidence::EVIDENCE_PENDING_FILE);
    assert!(!spec.output_dir.exists());
    let cli = PendingObservingCli {
        inner: FakeCli::ok(),
        pending: pending.clone(),
        labels: RefCell::new(Vec::new()),
    };
    let state = SequenceState::running(5);
    let hasher = FixedHasher(HASH);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let probe = clean_probe();
    let status = PendingObservingStatus {
        inner: FakeStatus::attached(&spec),
        pending,
        labels: RefCell::new(Vec::new()),
    };
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    let labels = cli.labels.borrow();
    assert_eq!(labels.len(), 4, "{labels:?}");
    for (index, expected) in [
        "before the first side effect",
        "after install",
        "after status after probe",
        "after stop",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            labels[index].contains(expected),
            "label {index}: '{}' does not contain '{expected}'",
            labels[index]
        );
    }
    drop(labels);
    let status_labels = status.labels.borrow();
    assert_eq!(status_labels.len(), 2, "{status_labels:?}");
    assert!(
        status_labels[0].contains("after start"),
        "{status_labels:?}"
    );
    assert!(
        status_labels[1].contains("after probe"),
        "{status_labels:?}"
    );
    drop(status_labels);
    assert!(outcome.final_path.is_some());
    assert!(!outcome.pending_path.exists());
    assert!(outcome
        .final_path
        .as_ref()
        .is_some_and(|path| path.exists()));
}

#[cfg(feature = "live-mode")]
#[test]
fn clean_machine_passes_with_unchanged_absent_after_install() {
    // A clean machine has no WinDivert before the window; the install
    // never creates the driver service, so after_install must still be
    // Absent. Only the attached status after start proves Running.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    assert!(outcome.final_path.as_ref().expect("final").exists());
    assert_eq!(
        outcome.evidence.transitions[0].windivert,
        WindivertState::Absent
    );
    assert_eq!(
        outcome.evidence.transitions[1].windivert,
        WindivertState::Absent
    );
    assert_eq!(
        outcome.evidence.transitions[2].windivert,
        WindivertState::Running
    );
    assert!(outcome
        .evidence
        .status_before
        .as_ref()
        .expect("before")
        .is_attached());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn absent_baseline_with_a_verified_delete_passes() {
    DELETING_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    // A clean machine whose window-created service was verified and
    // deleted: the journal runs Absent -> Absent -> Running -> Absent ->
    // Absent and the restore record carries the Delete action.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &DELETING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert!(outcome.final_path.as_ref().expect("final").exists());
    assert_eq!(
        outcome.evidence.transitions[0].windivert,
        WindivertState::Absent
    );
    assert_eq!(
        outcome.evidence.transitions[2].windivert,
        WindivertState::Running
    );
    assert_eq!(
        outcome.evidence.transitions[4].windivert,
        WindivertState::Absent
    );
    let restore = outcome.evidence.restore.as_ref().expect("restore record");
    assert_eq!(restore.action, RestoreAction::Delete);
    assert_eq!(outcome.evidence.controller_manifest_commit, spec.commit);
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn pre_uninstall_restore_failure_is_not_erased_by_the_post_cleanup_noop() {
    CLEANUP_FAILING_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    // The pre-uninstall restore is the one that unloads the driver. If it
    // fails and the post-cleanup observation then sees the baseline, the
    // window must still fail rather than publish a pass.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &CLEANUP_FAILING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().unwrap_or_default();
    assert!(
        failure.contains("WinDivert cleanup restore failed"),
        "unexpected failure: {failure}"
    );
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn cleanup_restore_runs_before_uninstall() {
    UNINSTALL_SEEN.store(false, std::sync::atomic::Ordering::SeqCst);
    ORDER_RESTORE_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = OrderWatchingCli {
        inner: FakeCli::ok(),
    };
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &ORDER_ASSERTING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert!(
        UNINSTALL_SEEN.load(std::sync::atomic::Ordering::SeqCst),
        "the window must still uninstall"
    );
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn a_failed_restore_with_a_matching_observation_fails_the_window() {
    FAILED_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &FAILED_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().unwrap_or_default();
    assert!(
        failure.contains("cleanup restore action 'failed'"),
        "unexpected failure: {failure}"
    );
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn controller_manifest_commit_mismatch_fails_before_any_side_effect() {
    // The manifest commit must equal the attested commit: a foreign
    // manifest refuses before staging, hashing or any CLI call.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    // Preflight must succeed so the run reaches the controller
    // attestation; the mismatch then refuses before any staging.
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let controller = WrongCommitController;
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &controller,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("foreign manifest");
    assert!(
        matches!(error, LiveError::Evidence(_)),
        "unexpected {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("does not match the reviewed commit"),
        "{error}"
    );
    assert!(!output.exists(), "no staging may be created");
    assert!(cli.calls().is_empty());
}

#[cfg(feature = "live-mode")]
#[test]
fn filter_id_expectation_without_an_observed_value_fails_closed() {
    // The shipped status document carries no filter id: an operator
    // expectation must fail the window, never pass silently.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let mut before = matching_doc(&spec);
    before.filter_id = None;
    before.counters.insert("pipeline.direct".to_owned(), 9);
    before.counters.insert("pipeline.packets".to_owned(), 11);
    let mut after = before.clone();
    after.counters.insert("pipeline.direct".to_owned(), 14);
    after.counters.insert("pipeline.packets".to_owned(), 12);
    let status = FakeStatus::scripted(vec![Ok(before)], vec![Ok(after)]);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.expect("failure message");
    assert!(
        failure.contains("reports no filter id"),
        "unexpected failure: {failure}"
    );
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn foreign_running_baseline_passes_when_unchanged() {
    // A foreign Running baseline must be returned to Running: install
    // never touches the driver service, so after_install stays Running.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert!(outcome.final_path.as_ref().expect("final").exists());
    assert!(outcome
        .evidence
        .transitions
        .iter()
        .all(|entry| entry.windivert == WindivertState::Running));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn start_failure_keeps_pending_and_still_uninstalls() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Start);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(4);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert!(outcome.pending_path.exists());
    assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
    assert_eq!(
        cli.calls(),
        vec![CliStep::Install, CliStep::Start, CliStep::Uninstall]
    );
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("start failed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_error_without_applied_change_does_not_uninstall() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Install);
    COUNTING_RESTORER_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &COUNTING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("install failed"));
    assert_eq!(
        COUNTING_RESTORER_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the post-cleanup observation runs when the window never installed"
    );
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn start_timeout_still_stops_and_uninstalls() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::timeout_at(CliStep::Start);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(4);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("start failed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn already_installed_is_a_pre_window_blocker_without_uninstall() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::already_installed();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    assert!(outcome.final_path.is_none());
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("already_installed"));
    let record = &outcome.evidence.commands[0];
    assert_eq!(record.step, "install");
    assert_eq!(record.exit_code, Some(1));
    assert!(record.stdout.is_empty());
    assert!(record.stderr.contains("already_installed"));
    assert!(record.stderr.contains("\"code\""));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn ok_already_installed_report_also_blocks_uninstall() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok_but_already_installed();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("already_installed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_timeout_without_an_install_record_rolls_back() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::timeout_at(CliStep::Install);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("install failed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_timeout_with_an_install_record_skips_uninstall() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::timeout_at(CliStep::Install);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &WITH_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("pre-existing"), "{failure}");
    assert!(failure.contains("uninstall is skipped"), "{failure}");
    assert!(failure.contains("residue"), "{failure}");
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_error_with_residue_from_this_attempt_rolls_back() {
    // A non-timeout install failure that still created the service, the
    // install record and both roots must roll back through the same
    // cleanup path as an uncertain (timed-out) install: the WinDivert
    // restore runs before the uninstall, then the uninstall runs.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Install);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    // Absent at preflight, registered but stopped after the failed
    // install, and gone again after the rollback uninstall.
    let adpi_state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let residue = InstallRoots {
        install_root_exists: true,
        data_root_exists: true,
    };
    let record = SequenceRecord::new(
        vec![Ok(false), Ok(true), Ok(false)],
        vec![
            Ok(InstallRoots::default()),
            Ok(residue),
            Ok(InstallRoots::default()),
        ],
    );
    let restorer = LocalCountingRestorer {
        calls: RefCell::new(0),
    };
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &adpi_state,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &restorer,
        record: &record,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
    assert_eq!(
        restorer.calls(),
        2,
        "pre-uninstall restore plus the post-cleanup observation"
    );
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("install failed"), "{failure}");
    assert!(failure.contains("residue"), "{failure}");
    assert!(failure.contains("rolled back"), "{failure}");
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_error_with_a_pre_existing_install_never_uninstalls() {
    // The install record existed before the window, so the residue seen
    // after the failed install may be pre-existing: the window must
    // leave it untouched and never run the rollback uninstall.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Install);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    // Registered before the window and still registered afterwards.
    let adpi_state = SequenceState::from(vec![
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::NotRunning),
    ]);
    let present = InstallRoots {
        install_root_exists: true,
        data_root_exists: true,
    };
    let record = SequenceRecord::new(vec![Ok(true), Ok(true)], vec![Ok(present), Ok(present)]);
    let restorer = LocalCountingRestorer {
        calls: RefCell::new(0),
    };
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &adpi_state,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &restorer,
        record: &record,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    assert_eq!(
        restorer.calls(),
        1,
        "only the post-cleanup observation runs; no pre-uninstall restore"
    );
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("pre-existing"), "{failure}");
    assert!(failure.contains("uninstall is skipped"), "{failure}");
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn install_error_with_undeterminable_residue_skips_uninstall() {
    // When the post-install state cannot be read, the window fails
    // closed: no rollback uninstall that could remove an install this
    // attempt did not create.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Install);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let unreadable = || Err("the install record cannot be inspected".to_owned());
    let record = SequenceRecord::new(
        vec![Ok(false), unreadable(), unreadable()],
        vec![Ok(InstallRoots::default())],
    );
    let restorer = LocalCountingRestorer {
        calls: RefCell::new(0),
    };
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &restorer,
        record: &record,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(cli.calls(), vec![CliStep::Install]);
    assert_eq!(restorer.calls(), 1);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("install failed"), "{failure}");
    assert!(failure.contains("cannot be determined"), "{failure}");
    assert!(failure.contains("uninstall is skipped"), "{failure}");
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn status_never_attached_fails_the_window() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::scripted(vec![Err("fake status: pipeline down".to_owned())], vec![]);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("status polling failed"), "{failure}");
    assert!(outcome.evidence.status_before.is_none());
    // Even the failed poll leaves its attempt in the command journal.
    let status_records: Vec<&crate::evidence::CliCommandRecord> = outcome
        .evidence
        .commands
        .iter()
        .filter(|command| command.step == "status")
        .collect();
    assert_eq!(status_records.len(), 1);
    assert_eq!(status_records[0].exit_code, Some(1));
    assert_eq!(outcome.evidence.counters.cli_commands, 5);
    // A failed batch has no accepted sample, so it never counts toward
    // `cli_failures`; the window failure it produces already blocks a
    // pass on its own.
    assert_eq!(outcome.evidence.counters.cli_failures, 0);
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn status_poll_waits_for_attachment() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let mut waiting = matching_doc(&spec);
    waiting.pipeline = "control_only".to_owned();
    let attached = matching_doc(&spec);
    let mut after = matching_doc(&spec);
    after.counters.insert("pipeline.direct".to_owned(), 25);
    let status = FakeStatus::scripted(
        vec![Ok(waiting.clone()), Ok(waiting), Ok(attached)],
        vec![Ok(after)],
    );
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert!(outcome.final_path.as_ref().expect("final").exists());
    assert_eq!(*status.poll_calls.borrow(), 1);
    // Two unattached polls plus the attaching one, then the after-probe
    // sample: every attempt is journaled as a repeatable status command.
    let status_records = outcome
        .evidence
        .commands
        .iter()
        .filter(|command| command.step == "status")
        .count();
    assert_eq!(status_records, 4);
    assert_eq!(outcome.evidence.counters.cli_commands, 8);
    assert!(outcome
        .evidence
        .commands
        .iter()
        .filter(|command| command.step == "status")
        .all(|command| command.exit_code == Some(0)));
    let _ = fs::remove_dir_all(output);
}

/// A superseded non-zero status retry neither counts as a CLI failure
/// nor blocks a pass: every attempt is journaled, but only the accepted
/// (attached) sample gates the outcome.
#[cfg(feature = "live-mode")]
#[test]
fn superseded_status_retry_does_not_block_pass() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let attached = matching_doc(&spec);
    let mut after = attached.clone();
    after.counters.insert("pipeline.direct".to_owned(), 25);
    let retry = StatusAttempt {
        exit_code: Some(1),
        wall_ms: 1,
        stdout: String::new(),
        stderr: "fake status: pipeline down".to_owned(),
    };
    let status = FakeStatus::scripted_raw(
        vec![(vec![retry, FakeStatus::attempt(&attached)], Ok(attached))],
        vec![Ok(after)],
    );
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert!(outcome.final_path.as_ref().expect("final").exists());
    // Four lifecycle commands plus the retry, the accepted poll sample
    // and the after-probe sample: every status attempt is journaled.
    assert_eq!(outcome.evidence.counters.cli_commands, 7);
    assert_eq!(outcome.evidence.counters.cli_failures, 0);
    let records: Vec<&crate::evidence::CliCommandRecord> = outcome
        .evidence
        .commands
        .iter()
        .filter(|command| command.step == "status")
        .collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].exit_code, Some(1));
    assert_eq!(records[1].exit_code, Some(0));
    assert_eq!(records[2].exit_code, Some(0));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn status_mismatch_with_run_inputs_fails_closed() {
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, Box<dyn Fn(&WindowSpec) -> StatusSnapshot>, &str)> = vec![
        (
            "config version",
            Box::new(|spec: &WindowSpec| {
                let mut document = matching_doc(spec);
                document.config_version += 1;
                document
            }),
            "config version",
        ),
        (
            "service name",
            Box::new(|spec: &WindowSpec| {
                let mut document = matching_doc(spec);
                document.service = "Other".to_owned();
                document
            }),
            "expected 'AdaptiveDPI'",
        ),
    ];
    for (label, mismatch, needle) in cases {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::from(vec![
            Ok(WindivertState::Absent),
            Ok(WindivertState::Absent),
            Ok(WindivertState::Running),
            Ok(WindivertState::NotRunning),
            Ok(WindivertState::Absent),
        ]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::scripted(vec![Ok(mismatch(&spec))], vec![]);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{label}");
        assert!(outcome.final_path.is_none(), "{label}");
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(failure.contains(needle), "{label}: {failure}");
        let _ = fs::remove_dir_all(output);
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn stop_failure_still_uninstalls() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Stop);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("stop failed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn uninstall_failure_fails_the_window() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::failing(CliStep::Uninstall);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert_eq!(
        cli.calls(),
        vec![
            CliStep::Install,
            CliStep::Start,
            CliStep::Stop,
            CliStep::Uninstall
        ]
    );
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("uninstall failed"));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn probe_nonzero_exit_fails_and_skips_after_status() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = FakeProbe(ProbeReport {
        exit_code: Some(1),
        timed_out: false,
        killed: false,
        leftover_processes_terminated: 0,
        active_processes_at_close: 0,
        total_processes: 1,
        wall_ms: 20,
    });
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::Absent),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Absent),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("probe exited with code 1"), "{failure}");
    assert!(outcome.evidence.status_before.is_some());
    assert!(outcome.evidence.status_after.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn probe_failure_and_restore_refusal_are_both_reported() {
    // Cleanup always runs after a failed probe. A restore refusal must
    // not be masked by the earlier failure: the operator needs both the
    // probe result and the WinDivert journal to recover safely.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = FakeProbe(ProbeReport {
        exit_code: Some(1),
        timed_out: false,
        killed: false,
        leftover_processes_terminated: 0,
        active_processes_at_close: 0,
        total_processes: 1,
        wall_ms: 20,
    });
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &REFUSING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("probe exited with code 1"), "{failure}");
    assert!(
        failure.contains("did not return the journaled observation"),
        "{failure}"
    );
    assert!(failure.contains("; "), "failures must be joined: {failure}");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn inputs_are_rehashed_before_first_use() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = CountingHasher {
        reads: RefCell::new(Vec::new()),
    };
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("pre-use hash check failed"), "{failure}");
    assert!(failure.contains("CLI binary"), "{failure}");
    assert!(cli.calls().is_empty());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn windivert_zip_is_rehashed_before_install() {
    // The ZIP passes preflight but is swapped before the install that
    // consumes it: the pre-use re-hash must fail closed with no CLI call.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = ZipFlipHasher {
        reads: RefCell::new(Vec::new()),
    };
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("pre-use hash check failed"), "{failure}");
    assert!(failure.contains("WinDivert ZIP"), "{failure}");
    assert!(cli.calls().is_empty());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn probe_flipped_after_the_status_poll_is_rejected() {
    // The poll can consume the whole command timeout. A probe swapped
    // after that poll must be re-hashed immediately before the spawn, and
    // no process may run.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = CountingProbe {
        runs: RefCell::new(0),
    };
    let hasher = ProbeFlipHasher {
        reads: RefCell::new(Vec::new()),
    };
    let state = SequenceState::running(3);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("pre-use hash check failed"), "{failure}");
    assert!(failure.contains("probe binary"), "{failure}");
    assert_eq!(*probe.runs.borrow(), 0, "no probe may be spawned");
    assert_eq!(*status.poll_calls.borrow(), 1, "the status poll ran first");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn paused_or_unapplied_status_fails_the_window() {
    for field in ["paused", "unapplied"] {
        let output = output_dir();
        let spec = spec(output.clone());
        let mut document = matching_doc(&spec);
        if field == "paused" {
            document.state = "paused".to_owned();
        } else {
            document.applied = false;
        }
        let status = FakeStatus::scripted(vec![Ok(document)], vec![Ok(matching_doc(&spec))]);
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let ports = Ports {
            hasher: &FixedHasher(HASH),
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{field}");
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        // A non-ready document never satisfies the poll, so the window
        // fails in the polling phase carrying the last poll reason.
        assert!(failure.contains("status polling failed"), "{failure}");
        let reason = if field == "paused" {
            "service state is 'paused'"
        } else {
            "applied=false"
        };
        assert!(failure.contains(reason), "{failure}");
        assert!(outcome.final_path.is_none());
        let _ = fs::remove_dir_all(output);
    }
}

#[test]
fn verifier_root_must_be_the_cli_directory() {
    let foreign = std::env::temp_dir().join(format!(
        "adpi-window-foreign-root-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&foreign).expect("foreign root");
    let mut spec = spec(output_dir());
    spec.windivert_verifier_root = foreign.clone();
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("foreign root");
    assert!(matches!(error, PreflightError::Verifier(_)));
    assert!(error.to_string().contains("CLI's own directory"));
    let _ = fs::remove_dir_all(foreign);
}

#[test]
fn install_source_must_be_the_cli_service_binary() {
    let mut spec = spec(output_dir());
    let foreign = spec.binary.with_file_name("other-binary.exe");
    fs::write(&foreign, b"fake input").expect("foreign binary");
    spec.binary = foreign.clone();
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("wrong install source");
    assert!(matches!(error, PreflightError::InstallSource(_)));
    assert!(error.to_string().contains("adpi-service.exe"));
    let _ = fs::remove_file(foreign);
}

#[test]
fn validated_install_paths_returns_canonical_inputs() {
    let spec = spec(output_dir());
    let paths = validated_install_paths(&spec).expect("valid install inputs");
    assert_eq!(
        paths.binary,
        fs::canonicalize(&spec.binary).expect("canonical")
    );
    assert_eq!(
        paths.verifier,
        fs::canonicalize(&spec.windivert_verifier).expect("canonical")
    );
    assert_eq!(
        paths.cli_dir,
        fs::canonicalize(spec.cli.parent().unwrap()).expect("canonical")
    );
}

#[test]
fn verifier_script_may_live_anywhere_under_the_cli_directory() {
    let spec = spec(output_dir());
    let scripts = spec.cli.parent().expect("cli dir").join("scripts");
    fs::create_dir(&scripts).expect("scripts dir");
    let script = scripts.join("verify-windivert-package.ps1");
    fs::write(&script, b"fake verifier").expect("verifier");
    let mut moved = spec.clone();
    moved.windivert_verifier = script.clone();
    let paths = validated_install_paths(&moved).expect("nested verifier");
    assert_eq!(
        paths.verifier,
        fs::canonicalize(&script).expect("canonical")
    );
}

#[test]
fn verifier_script_outside_the_cli_directory_is_rejected() {
    let mut spec = spec(output_dir());
    let sibling = spec
        .cli
        .parent()
        .expect("cli dir")
        .parent()
        .expect("parent")
        .join("verify-windivert-package.ps1");
    fs::write(&sibling, b"fake verifier").expect("verifier");
    spec.windivert_verifier = sibling.clone();
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &AcceptVerifier,
        &NO_RECORD,
    )
    .expect_err("sibling verifier");
    assert!(matches!(error, PreflightError::Verifier(_)));
    assert!(error.to_string().contains("under the CLI directory"));
    let _ = fs::remove_file(sibling);
}

#[cfg(windows)]
#[test]
fn verifier_symlink_is_rejected_by_the_real_validator() {
    // The real Task 15 validator must reject a reparse-pointed script
    // even when every other check would pass; creating a symlink needs
    // a privilege the test may not have, so that case skips loudly.
    let dir = input_tree();
    let target = dir.join("verify-windivert-package.ps1");
    let link = dir.join("link-verify.ps1");
    if std::os::windows::fs::symlink_file(&target, &link).is_err() {
        eprintln!("SKIP: symlink privilege unavailable");
        return;
    }
    let error = adpi_win::installer_windows::validate_verifier_script_object(&link, &dir)
        .expect_err("symlink verifier must be rejected");
    let message = error.to_string();
    assert!(
        message.contains("reparse point") || message.contains("regular file"),
        "unexpected validator rejection: {error}"
    );
    let _ = fs::remove_file(link);
}

#[test]
fn verifier_script_must_be_a_regular_file() {
    let spec = spec(output_dir());
    let scripts = spec.cli.parent().expect("cli dir").join("scripts");
    fs::create_dir(&scripts).expect("scripts dir");
    let mut directory = spec.clone();
    directory.windivert_verifier = scripts;
    let error = validated_install_paths(&directory).expect_err("directory verifier");
    assert!(matches!(error, PreflightError::Verifier(_)));
    assert!(error.to_string().contains("regular file"));
}

#[cfg(feature = "live-mode")]
#[test]
fn after_install_is_compared_with_the_pre_window_baseline() {
    // The install never creates or starts the driver service, so after
    // install the SCM state must be unchanged from the pre-window
    // baseline: Absent, NotRunning and Running baselines each fail when
    // the observed state differs.
    for baseline in [
        WindivertState::Absent,
        WindivertState::NotRunning,
        WindivertState::Running,
    ] {
        let observed = if baseline == WindivertState::Running {
            WindivertState::NotRunning
        } else {
            WindivertState::Running
        };
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state =
            SequenceState::from(vec![Ok(baseline), Ok(observed), Ok(baseline), Ok(baseline)]);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record: &NO_RECORD,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{baseline}");
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(
            failure.contains("unchanged pre-window baseline"),
            "{baseline}: {failure}"
        );
        // Exit 0 counts as applied even though the install never
        // materialized the observed state, so rollback still runs.
        assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
        let _ = fs::remove_dir_all(output);
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn after_start_requires_running_windivert() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::NotRunning),
        Ok(WindivertState::Running),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("must be running"));
    let _ = fs::remove_dir_all(output);
}

#[test]
fn rejected_verifier_blocks_preflight() {
    let spec = spec(output_dir());
    let error = run_preflight(
        &spec,
        &FixedHasher(HASH),
        &SequenceState::running(1),
        &ABSENT_STATE,
        &FakeElevation(true),
        &RejectVerifier,
        &NO_RECORD,
    )
    .expect_err("verifier");
    assert!(matches!(error, PreflightError::Verifier(_)));
    assert!(error.to_string().contains("untrusted"));
}

#[test]
fn install_report_parse_rejects_garbage() {
    assert!(super::parse_install_report("not json").is_err());
    assert!(super::parse_install_report("{\"status\":\"error\"}").is_err());
    assert!(super::parse_install_report(INSTALL_JSON).is_ok());
    // The install contract pins a stopped service: a report that claims
    // the service is running (or names any other state) is not an install
    // report this window may carry into evidence.
    for state in ["running", "start_pending", "paused", ""] {
        let document = serde_json::json!({
            "status": "installed",
            "install_root": "C:/x",
            "data_root": "C:/y",
            "state": state,
        })
        .to_string();
        assert!(
            super::parse_install_report(&document).is_err(),
            "state {state:?} must be refused"
        );
    }
    for state in ["stopped", "installed", "STOPPED"] {
        let document = serde_json::json!({
            "status": "installed",
            "install_root": "C:/x",
            "data_root": "C:/y",
            "state": state,
        })
        .to_string();
        assert!(
            super::parse_install_report(&document).is_ok(),
            "state {state:?} must be accepted"
        );
    }
    assert!(super::parse_install_report(
        "{\"status\":\"installed\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"state\":\"caf\u{e9}\"}"
    )
    .is_err());
}

#[cfg(feature = "live-mode")]
#[test]
fn corrupt_install_report_fails_closed() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::corrupt_install_report();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.final_path.is_none());
    assert!(outcome
        .evidence
        .failure
        .as_deref()
        .expect("failure")
        .contains("install report failed"));
    // CLI exit 0 counts as applied even without a parsable report.
    assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn probe_timeout_fails_and_never_publishes() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = FakeProbe(ProbeReport {
        exit_code: Some(1),
        timed_out: true,
        killed: true,
        leftover_processes_terminated: 0,
        active_processes_at_close: 0,
        total_processes: 1,
        wall_ms: 5000,
    });
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    assert!(outcome.evidence.counters.probe_timed_out);
    assert!(outcome.evidence.counters.probe_killed);
    assert!(outcome.pending_path.exists());
    assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn changed_windivert_state_blocks_pass() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let states = SequenceState::from(vec![
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
    ]);
    let hasher = FixedHasher(HASH);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &states,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &REFUSING_RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(
        failure.contains("did not return the journaled observation"),
        "{failure}"
    );
    assert!(failure.contains("journal: pre_window=running"), "{failure}");
    assert!(failure.contains("restore=absent"), "{failure}");
    assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn evidence_is_ascii_and_binds_the_nonce() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    let evidence_path = outcome.final_path.as_ref().expect("final evidence");
    let text = fs::read_to_string(evidence_path).expect("final");
    assert!(text.is_ascii());
    assert!(text.contains(NONCE));
    assert!(text.contains("\"commit\""));
    assert!(text.contains("\"filter_id\""));
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn existing_output_directory_fails_before_any_cli_call() {
    let output = output_dir();
    fs::create_dir(&output).expect("pre-existing output");
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("existing output");
    assert!(matches!(
        error,
        LiveError::Preflight(PreflightError::NotReady(_))
    ));
    assert!(error.to_string().contains("output directory"));
    assert!(cli.calls().is_empty());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn observed_config_version_is_bound_and_operator_expectation_is_gated() {
    // No operator expectation: the accepted status document supplies the
    // evidence binding and the window passes.
    let output = output_dir();
    let mut window_spec = spec(output.clone());
    window_spec.config_version = None;
    window_spec.filter_id = None;
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let mut document = matching_doc(&window_spec);
    document.config_version = 9;
    let mut after = document.clone();
    after.counters.insert("pipeline.direct".to_owned(), 14);
    let status = FakeStatus::scripted(vec![Ok(document)], vec![Ok(after)]);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&window_spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    assert_eq!(outcome.evidence.config_version, Some(9));
    assert_eq!(outcome.evidence.filter_id, None);
    let _ = fs::remove_dir_all(output);

    // An operator expectation that disagrees with the observed document
    // fails closed instead of being ignored.
    let output = output_dir();
    let window_spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let mut document = matching_doc(&window_spec);
    document.config_version = 9;
    let status = FakeStatus::scripted(vec![Ok(document)], Vec::new());
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&window_spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("operator expectation 4"), "{failure}");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn a_stopped_foreign_service_is_started_from_the_journal() {
    // The window's stop unloads the foreign driver; the restorer starts
    // it again and the restored observation matches the journal.
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::from(vec![
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::Running),
        Ok(WindivertState::NotRunning),
    ]);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    struct StartingRestorer;
    impl StateRestorer for StartingRestorer {
        fn restore(&self, baseline: &ServiceObservation) -> Result<RestoreOutcome, String> {
            let mut before = baseline.clone();
            before.state = WindivertState::NotRunning;
            Ok(RestoreOutcome {
                service: crate::state::WINDIVERT_SERVICE_NAME.to_owned(),
                action: RestoreAction::Start,
                before,
                after: baseline.clone(),
                attempts: 2,
                error: None,
            })
        }
    }
    let restore = StartingRestorer;
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &restore,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    let record = outcome.evidence.restore.as_ref().expect("restore record");
    assert_eq!(record.action, RestoreAction::Start);
    assert_eq!(record.attempts, 2);
    assert_eq!(
        outcome.evidence.transitions[3].windivert,
        WindivertState::NotRunning
    );
    assert_eq!(
        outcome.evidence.transitions[4].windivert,
        WindivertState::Running
    );
    assert!(outcome.final_path.is_some());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn lifecycle_reports_are_checked_against_the_real_cli_contract() {
    assert!(super::verify_state_document(
        "{\"status\":\"ok\",\"state\":\"running\"}",
        CliStep::Start,
        "running"
    )
    .is_ok());
    assert!(super::verify_state_document(
        "{\"status\":\"ok\",\"state\":\"stopped\"}",
        CliStep::Start,
        "running"
    )
    .is_err());
    assert!(super::verify_state_document("", CliStep::Stop, "stopped").is_err());
    assert!(super::verify_state_document(
        "{\"status\":\"error\",\"code\":\"start_timeout\"}",
        CliStep::Start,
        "running"
    )
    .is_err());
    assert!(super::verify_uninstall_document(
        "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
    )
    .is_ok());
    assert!(super::verify_uninstall_document(
        "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\"}"
    )
    .is_err());
    // The real error document is recognized by its stable code, and the
    // failure text carries it without parsing the message.
    assert_eq!(
        super::cli_error_code_suffix(
            "{\"status\":\"error\",\"code\":\"already_installed\",\"message\":\"x\"}"
        ),
        " (already_installed)"
    );
}

#[cfg(feature = "live-mode")]
struct ResiduePresent;

#[cfg(feature = "live-mode")]
impl InstallRecordCheck for ResiduePresent {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(true)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Ok(InstallRoots {
            install_root_exists: true,
            data_root_exists: true,
        })
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries {
            install_entries: vec!["foreign.dll".to_owned()],
            data_entries: vec!["install.json".to_owned()],
        })
    }
}

#[cfg(feature = "live-mode")]
struct ResidueEntriesPresent {
    install_entries: Vec<String>,
    data_entries: Vec<String>,
}

#[cfg(feature = "live-mode")]
impl InstallRecordCheck for ResidueEntriesPresent {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(true)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Ok(InstallRoots {
            install_root_exists: true,
            data_root_exists: true,
        })
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries {
            install_entries: self.install_entries.clone(),
            data_entries: self.data_entries.clone(),
        })
    }
}

#[cfg(feature = "live-mode")]
struct WrongCliController;

#[cfg(feature = "live-mode")]
impl ControllerSource for WrongCliController {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        Ok(ControllerIdentity {
            path: r"C:\Staging\adpi-window.exe".to_owned(),
            sha256: HASH.to_owned(),
            manifest_sha256: OTHER_HASH.to_owned(),
            manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            manifest_cli_sha256: OTHER_HASH.to_owned(),
            manifest_binary_sha256: HASH.to_owned(),
        })
    }
}

#[cfg(feature = "live-mode")]
struct WrongBinaryController;

#[cfg(feature = "live-mode")]
impl ControllerSource for WrongBinaryController {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        Ok(ControllerIdentity {
            path: r"C:\Staging\adpi-window.exe".to_owned(),
            sha256: HASH.to_owned(),
            manifest_sha256: OTHER_HASH.to_owned(),
            manifest_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            manifest_cli_sha256: HASH.to_owned(),
            manifest_binary_sha256: OTHER_HASH.to_owned(),
        })
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_residue_absent_is_observed_and_passes() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
    assert!(!cleanup.record_present);
    assert!(!cleanup.install_root_exists);
    assert!(!cleanup.data_root_exists);
    assert_eq!(cleanup.adpi_state, WindivertState::Absent);
    assert!(cleanup.preserved_files.is_empty());
    assert!(outcome.final_path.is_some());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_residue_present_fails_closed() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &ResiduePresent,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("residue"), "{failure}");
    let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
    assert!(cleanup.record_present);
    assert!(cleanup.install_root_exists);
    assert!(cleanup.preserved_files.is_empty());
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_preserved_files_explain_every_residue() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::preserving(vec!["foreign.dll".to_owned()]);
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &ResiduePresent,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Pass);
    let cleanup = outcome.evidence.cleanup.as_ref().expect("cleanup");
    assert_eq!(cleanup.preserved_files, vec!["foreign.dll".to_owned()]);
    assert!(cleanup.install_root_exists && cleanup.record_present);
    assert!(cleanup.data_root_exists);
    assert_eq!(cleanup.adpi_state, WindivertState::Absent);
    assert!(outcome.final_path.is_some());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_preserved_files_do_not_excuse_unexplained_residue() {
    // A preserved name is not a wildcard: the install record alone, an
    // absolute or traversal entry, and a missing record for a present
    // entry all fail closed.
    let output = output_dir();
    let spec = spec(output.clone());
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let cases: [(&str, Vec<String>, &dyn InstallRecordCheck); 3] = [
        ("record only", vec!["foreign.dll".to_owned()], &WITH_RECORD),
        (
            "absolute entry",
            vec!["C:\\payload\\foreign.dll".to_owned()],
            &ResiduePresent,
        ),
        (
            "traversal entry",
            vec!["payload/../foreign.dll".to_owned()],
            &ResiduePresent,
        ),
    ];
    for (label, preserved, record) in cases {
        let cli = FakeCli::preserving(preserved);
        let state = SequenceState::running(5);
        let status = FakeStatus::attached(&spec);
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            adpi_state: &ABSENT_STATE,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            status: &status,
            restore: &RESTORER,
            record,
            clock: &WALL_CLOCK,
            staging: &staging,
            controller: &STUB_CONTROLLER,
        };
        let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail, "{label} must fail");
        let failure = outcome.evidence.failure.as_deref().expect("failure");
        assert!(
            failure.contains("post-cleanup residue check failed"),
            "{label}: {failure}"
        );
        assert!(failure.contains("journal:"), "{label}: {failure}");
        assert!(outcome.final_path.is_none(), "{label}");
        let _ = fs::remove_dir_all(&output);
    }
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_residue_reconciliation_requires_exact_subset() {
    // Extra residual files fail even when the preserved entry itself is
    // observed.
    let output = output_dir();
    let spec1 = spec(output.clone());
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec1);
    let record = ResidueEntriesPresent {
        install_entries: vec!["foreign.dll".to_owned(), "extra.dll".to_owned()],
        data_entries: vec!["install.json".to_owned()],
    };
    let cli = FakeCli::preserving(vec!["foreign.dll".to_owned()]);
    let state = SequenceState::running(5);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &record,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec1, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("not in preserved_files"), "{failure}");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(&output);

    // A preserved entry missing from disk fails even when every observed
    // entry is allowed.
    let output2 = output_dir();
    let spec2 = spec(output2.clone());
    let record2 = ResidueEntriesPresent {
        install_entries: vec!["foreign.dll".to_owned()],
        data_entries: vec!["install.json".to_owned()],
    };
    let cli2 = FakeCli::preserving(vec!["foreign.dll".to_owned(), "other.dll".to_owned()]);
    let state2 = SequenceState::running(5);
    let status2 = FakeStatus::attached(&spec2);
    let ports2 = Ports {
        hasher: &hasher,
        state: &state2,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli2,
        probe: &probe,
        status: &status2,
        restore: &RESTORER,
        record: &record2,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec2, &ports2, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(failure.contains("was not observed"), "{failure}");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(&output2);
}

#[cfg(feature = "live-mode")]
#[test]
fn post_cleanup_registered_service_fails_closed() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(5);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    // Preflight accepts the absent service; the post-cleanup re-read then
    // sees a service that uninstall should have removed.
    let adpi_state = SequenceState::from(vec![
        Ok(WindivertState::Absent),
        Ok(WindivertState::NotRunning),
    ]);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &adpi_state,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let outcome = run_live_for_test(&spec, &ports, NONCE).expect("live");
    assert_eq!(outcome.evidence.outcome, Outcome::Fail);
    let failure = outcome.evidence.failure.as_deref().expect("failure");
    assert!(
        failure.contains("AdaptiveDPI service is 'not_running'"),
        "{failure}"
    );
    assert!(failure.contains("expected absent"), "{failure}");
    assert!(failure.contains("journal:"), "{failure}");
    assert!(outcome.final_path.is_none());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn package_manifest_cli_mismatch_fails_before_any_side_effect() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let controller = WrongCliController;
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &controller,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("cli mismatch");
    assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
    assert!(error.to_string().contains("cli_sha256"), "{error}");
    assert!(!output.exists());
    assert!(cli.calls().is_empty());
}

#[cfg(feature = "live-mode")]
#[test]
fn package_manifest_binary_mismatch_fails_before_any_side_effect() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let controller = WrongBinaryController;
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &controller,
    };
    let error = run_live(&spec, &ports, NONCE).expect_err("binary mismatch");
    assert!(matches!(error, LiveError::Evidence(_)), "{error:?}");
    assert!(error.to_string().contains("binary_sha256"), "{error}");
    assert!(!output.exists());
    assert!(cli.calls().is_empty());
}

#[cfg(feature = "live-mode")]
#[test]
fn run_live_rejects_a_non_live_mode() {
    let output = output_dir();
    let mut dry_spec = spec(output.clone());
    dry_spec.mode = Mode::DryRun;
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = FixedHasher(HASH);
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&dry_spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let error = run_live(&dry_spec, &ports, NONCE).expect_err("mode");
    assert!(matches!(error, LiveError::LiveDisabled(_)), "{error:?}");
    assert!(cli.calls().is_empty());
    let _ = fs::remove_dir_all(output);
}

#[cfg(feature = "live-mode")]
#[test]
fn uninstall_report_preserved_files_are_parsed() {
    assert_eq!(
        super::parse_uninstall_report(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\"}"
        )
        .expect("no preserved"),
        Vec::<String>::new()
    );
    assert_eq!(
        super::parse_uninstall_report(
            "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"preserved_files\":[\"WinDivert64.sys\"]}"
        )
        .expect("preserved"),
        vec!["WinDivert64.sys".to_owned()]
    );
    assert!(super::parse_uninstall_report(
        "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"preserved_files\":[\"\"]}"
    )
    .is_err());
    assert!(super::parse_uninstall_report(
        "{\"status\":\"uninstalled\",\"install_root\":\"C:/x\"}"
    )
    .is_err());
}

#[cfg(feature = "live-mode")]
#[test]
fn invalid_nonce_fails_before_staging() {
    let output = output_dir();
    let spec = spec(output.clone());
    let cli = FakeCli::ok();
    let probe = clean_probe();
    let hasher = PanicHasher;
    let state = SequenceState::running(1);
    let elevation = FakeElevation(true);
    let staging = PlainStaging;
    let verifier = AcceptVerifier;
    let status = FakeStatus::attached(&spec);
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &ABSENT_STATE,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &RESTORER,
        record: &NO_RECORD,
        clock: &WALL_CLOCK,
        staging: &staging,
        controller: &STUB_CONTROLLER,
    };
    let error = run_live(&spec, &ports, "xyz").expect_err("nonce");
    assert!(matches!(error, LiveError::Evidence(_)));
    assert!(!output.exists());
}
