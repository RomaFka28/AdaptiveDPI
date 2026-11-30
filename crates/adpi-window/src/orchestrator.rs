//! Preflight and live window orchestration over narrow ports.
//!
//! [run_preflight] only reads. [run_live] checks elevation, repeats preflight,
//! creates the exclusive staging directory and then runs install / start /
//! probe / stop / uninstall. A failing step never stops cleanup and never
//! publishes final evidence.

use std::fmt;
use std::path::PathBuf;

use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
use crate::evidence::{
    Counters, Evidence, EvidenceStore, InstallReportSummary, JournalStep, Outcome, RunBinding,
    StagingFactory, Transition, EVIDENCE_SCHEMA_VERSION,
};
use crate::hash::FileHasher;
use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::spec::{revalidate_use_path, WindowSpec};
use crate::state::{StateReader, WindivertState};
use crate::text::{parse_hex_exact, sanitize, unix_now_ms};

/// Ports used by the orchestrator.
pub struct Ports<'a> {
    /// File hashing.
    pub hasher: &'a dyn FileHasher,
    /// Read-only WinDivert state.
    pub state: &'a dyn StateReader,
    /// Token elevation check.
    pub elevation: &'a dyn ElevationCheck,
    /// WinDivert verifier script and protected root check.
    pub verifier: &'a dyn VerifierCheck,
    /// Prebuilt CLI invocation.
    pub cli: &'a dyn CliRunner,
    /// Probe process execution.
    pub probe: &'a dyn ProbeRunner,
    /// Exclusive staging directory.
    pub staging: &'a dyn StagingFactory,
}

/// WinDivert verifier check port.
///
/// Production validates the script and its protected root with the Task 15
/// validator; tests inject an accepting or rejecting fake so no protected
/// files are needed.
pub trait VerifierCheck {
    /// Validates the verifier script under its protected root.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the pair is missing, untrusted or
    /// otherwise unusable for a real install.
    fn check(&self, script: &std::path::Path, root: &std::path::Path) -> Result<PathBuf, String>;
}

/// Production verifier backed by the Task 15 validator.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductionVerifier;

#[cfg(windows)]
impl VerifierCheck for ProductionVerifier {
    fn check(&self, script: &std::path::Path, root: &std::path::Path) -> Result<PathBuf, String> {
        adpi_win::installer_windows::validate_verifier_script(script, root)
            .map_err(|error| sanitize(&error.to_string()))
    }
}

/// Elevation check port.
pub trait ElevationCheck {
    /// Returns true when the process token is elevated.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the token cannot be inspected.
    fn is_elevated(&self) -> Result<bool, String>;
}

/// Successful preflight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    /// Baseline WinDivert state.
    pub windivert: WindivertState,
    /// Observation time, Unix milliseconds.
    pub observed_unix_ms: u64,
}

/// Preflight failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreflightError {
    /// A file could not be read or hashed.
    Hash {
        /// Value label.
        label: &'static str,
        /// ASCII message.
        message: String,
    },
    /// A file hash differs from the pin.
    Mismatch {
        /// Value label.
        label: &'static str,
        /// Pinned hash.
        expected: String,
        /// Observed hash.
        actual: String,
    },
    /// A path failed point-of-use containment before any side effect.
    Path(String),
    /// The verifier script/root pair is missing or untrusted; a real install
    /// would fail after elevation, so the window blocks here instead.
    Verifier(String),
    /// The WinDivert state could not be observed.
    State(String),
}

impl fmt::Display for PreflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash { label, message } => write!(formatter, "{label}: {message}"),
            Self::Mismatch {
                label,
                expected,
                actual,
            } => write!(
                formatter,
                "{label} hash mismatch: expected {expected}, got {actual}"
            ),
            Self::Path(message) => write!(formatter, "{message}"),
            Self::Verifier(message) => write!(formatter, "{message}"),
            Self::State(message) => write!(formatter, "WinDivert state: {message}"),
        }
    }
}

impl std::error::Error for PreflightError {}

/// Live setup failure. A window that starts and then fails is reported through
/// [LiveOutcome] with [Outcome::Fail], not through this error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveError {
    /// `live` was requested without an elevated token.
    ElevationRequired,
    /// The elevation probe failed.
    Elevation(String),
    /// Preflight rejected the window.
    Preflight(PreflightError),
    /// The staging directory could not be created.
    Staging(String),
    /// Evidence could not be written or published.
    Evidence(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ElevationRequired => formatter.write_str("live mode requires an elevated token"),
            Self::Elevation(message) => write!(formatter, "elevation check failed: {message}"),
            Self::Preflight(error) => write!(formatter, "{error}"),
            Self::Staging(message) => write!(formatter, "staging: {message}"),
            Self::Evidence(message) => write!(formatter, "evidence: {message}"),
        }
    }
}

impl std::error::Error for LiveError {}

/// Result of one completed live window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveOutcome {
    /// Written evidence.
    pub evidence: Evidence,
    /// Exclusive staging directory.
    pub staging_dir: PathBuf,
    /// Always present pending path.
    pub pending_path: PathBuf,
    /// Final path, present only for a pass after successful cleanup.
    pub final_path: Option<PathBuf>,
}

/// Verifies hashes and reads the baseline state without changing anything.
///
/// # Errors
///
/// Returns [PreflightError] for an unreadable or mismatched file, or an
/// unreadable WinDivert state.
pub fn run_preflight(
    spec: &WindowSpec,
    hasher: &dyn FileHasher,
    state: &dyn StateReader,
    verifier: &dyn VerifierCheck,
) -> Result<PreflightReport, PreflightError> {
    for (label, path) in [
        ("candidate binary", spec.binary.as_path()),
        ("WinDivert ZIP", spec.windivert_zip.as_path()),
        ("probe binary", spec.probe.as_path()),
        ("CLI binary", spec.cli.as_path()),
        (
            "WinDivert verifier script",
            spec.windivert_verifier.as_path(),
        ),
        (
            "WinDivert verifier protected root",
            spec.windivert_verifier_root.as_path(),
        ),
    ] {
        revalidate_use_path(path, label).map_err(PreflightError::Path)?;
    }
    verify_hash(
        hasher,
        &spec.binary,
        &spec.binary_sha256,
        "candidate binary",
    )?;
    verify_hash(
        hasher,
        &spec.windivert_zip,
        &spec.windivert_zip_sha256,
        "WinDivert ZIP",
    )?;
    verify_hash(hasher, &spec.probe, &spec.probe_sha256, "probe binary")?;
    verify_hash(hasher, &spec.cli, &spec.cli_sha256, "CLI binary")?;
    verifier
        .check(&spec.windivert_verifier, &spec.windivert_verifier_root)
        .map_err(PreflightError::Verifier)?;
    let windivert = state
        .read()
        .map_err(|message| PreflightError::State(sanitize(&message)))?;
    Ok(PreflightReport {
        windivert,
        observed_unix_ms: unix_now_ms(),
    })
}

fn verify_hash(
    hasher: &dyn FileHasher,
    path: &std::path::Path,
    expected: &str,
    label: &'static str,
) -> Result<(), PreflightError> {
    let actual = hasher
        .sha256_file(path)
        .map_err(|message| PreflightError::Hash {
            label,
            message: sanitize(&message),
        })?;
    if actual != expected {
        return Err(PreflightError::Mismatch {
            label,
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Runs one live window.
///
/// # Errors
///
/// Returns [LiveError] when elevation is missing, preflight fails, or the
/// staging/evidence files cannot be created. Failures after staging starts are
/// captured in evidence and returned as [Outcome::Fail].
pub fn run_live(
    spec: &WindowSpec,
    ports: &Ports<'_>,
    nonce: &str,
) -> Result<LiveOutcome, LiveError> {
    parse_hex_exact(nonce, 16, "nonce").map_err(LiveError::Evidence)?;

    let elevated = ports
        .elevation
        .is_elevated()
        .map_err(|message| LiveError::Elevation(sanitize(&message)))?;
    if !elevated {
        return Err(LiveError::ElevationRequired);
    }

    let preflight = run_preflight(spec, ports.hasher, ports.state, ports.verifier)
        .map_err(LiveError::Preflight)?;

    let store = EvidenceStore::open(&spec.output_dir, &spec.window_id, nonce, ports.staging)
        .map_err(|error| LiveError::Staging(error.to_string()))?;

    let started_unix_ms = unix_now_ms();
    let mut transitions = vec![Transition::new(
        JournalStep::PreWindow,
        preflight.windivert,
        preflight.observed_unix_ms,
    )];
    let mut counters = Counters::default();
    let mut failure: Option<String> = None;
    let mut install_report: Option<InstallReportSummary> = None;
    let install_attempted = true;
    let mut installed = false;
    let mut started_service = false;
    let mut start_timed_out = false;

    match run_cli(ports.cli, CliStep::Install, &mut counters) {
        Ok(outcome) => {
            installed = true;
            match parse_install_report(&outcome.stdout) {
                Ok(report) => install_report = Some(report),
                Err(message) => {
                    set_failure(&mut failure, format!("install report failed: {message}"))
                }
            }
        }
        Err(step) => set_failure(&mut failure, format!("install failed: {}", step.message)),
    }
    if installed {
        read_state(
            ports.state,
            JournalStep::AfterInstall,
            "after install",
            &mut transitions,
            &mut failure,
        );
    }

    if installed && failure.is_none() {
        match run_cli(ports.cli, CliStep::Start, &mut counters) {
            Ok(_) => started_service = true,
            Err(step) => {
                start_timed_out = step.timed_out;
                set_failure(&mut failure, format!("start failed: {}", step.message));
            }
        }
        if started_service {
            read_state(
                ports.state,
                JournalStep::AfterStart,
                "after start",
                &mut transitions,
                &mut failure,
            );
        }
    }

    if started_service && failure.is_none() {
        match ports.probe.run(&ProbeRequest {
            program: spec.probe.clone(),
            timeout: spec.probe_timeout,
        }) {
            Ok(report) => {
                counters.apply(&report);
                if let Some(message) = probe_failure(&report) {
                    set_failure(&mut failure, message);
                }
            }
            Err(message) => {
                set_failure(
                    &mut failure,
                    format!("probe failed: {}", sanitize(&message)),
                );
            }
        }
    }

    if started_service || start_timed_out {
        if let Err(step) = run_cli(ports.cli, CliStep::Stop, &mut counters) {
            set_failure(&mut failure, format!("stop failed: {}", step.message));
        }
    }
    read_state(
        ports.state,
        JournalStep::AfterStop,
        "after stop",
        &mut transitions,
        &mut failure,
    );

    if install_attempted {
        if let Err(step) = run_cli(ports.cli, CliStep::Uninstall, &mut counters) {
            set_failure(&mut failure, format!("uninstall failed: {}", step.message));
        }
    }
    let restored = read_state(
        ports.state,
        JournalStep::Restore,
        "restore",
        &mut transitions,
        &mut failure,
    );
    if let Some(restored) = restored {
        if restored != preflight.windivert {
            set_failure(
                &mut failure,
                format!(
                    "WinDivert state was '{}' before the window and '{}' after restore; manual restore is required",
                    preflight.windivert, restored
                ),
            );
        }
    }

    let outcome = if failure.is_none() {
        Outcome::Pass
    } else {
        Outcome::Fail
    };
    let evidence = Evidence {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        window_id: spec.window_id.clone(),
        nonce: nonce.to_owned(),
        commit: spec.commit.clone(),
        binary_sha256: spec.binary_sha256.clone(),
        cli_sha256: spec.cli_sha256.clone(),
        probe_sha256: spec.probe_sha256.clone(),
        windivert_zip_sha256: spec.windivert_zip_sha256.clone(),
        config_version: spec.config_version,
        filter_id: spec.filter_id.clone(),
        outcome,
        failure: failure.clone(),
        started_unix_ms,
        finished_unix_ms: unix_now_ms(),
        counters,
        install: install_report,
        transitions,
    };
    evidence
        .validate_bound(&RunBinding {
            window_id: &spec.window_id,
            nonce,
            config_version: spec.config_version,
            filter_id: &spec.filter_id,
        })
        .map_err(|error| LiveError::Evidence(error.to_string()))?;

    let pending_path = store
        .write_pending(&evidence)
        .map_err(|error| LiveError::Evidence(error.to_string()))?;
    let final_path = if outcome == Outcome::Pass {
        Some(
            store
                .publish_pass()
                .map_err(|error| LiveError::Evidence(error.to_string()))?,
        )
    } else {
        None
    };

    Ok(LiveOutcome {
        evidence,
        staging_dir: store.staging_dir().to_path_buf(),
        pending_path,
        final_path,
    })
}

/// One failed CLI step: the message plus whether the bounded wait expired.
///
/// The timeout bit drives rollback: a timed-out step may still have taken
/// effect, so the window stops or uninstalls afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StepFailure {
    message: String,
    timed_out: bool,
}

fn run_cli(
    runner: &dyn CliRunner,
    step: CliStep,
    counters: &mut Counters,
) -> Result<CliOutcome, StepFailure> {
    counters.cli_commands = counters.cli_commands.saturating_add(1);
    match runner.run(step) {
        Ok(outcome) if outcome.exit_code == 0 => Ok(outcome),
        Ok(outcome) => {
            counters.cli_failures = counters.cli_failures.saturating_add(1);
            Err(StepFailure {
                message: sanitize(&format!("exit code {}", outcome.exit_code)),
                timed_out: false,
            })
        }
        Err(error) => {
            counters.cli_failures = counters.cli_failures.saturating_add(1);
            Err(cli_failure_text(&error))
        }
    }
}

fn cli_failure_text(error: &CliError) -> StepFailure {
    let suffix = if error.timed_out { " (timeout)" } else { "" };
    StepFailure {
        message: sanitize(&format!("{}{suffix}", error.message)),
        timed_out: error.timed_out,
    }
}

/// Parses the install command stdout into the evidence-bound report.
///
/// # Errors
///
/// Returns a precise ASCII message when the stdout is not the expected
/// install JSON document.
fn parse_install_report(stdout: &str) -> Result<InstallReportSummary, String> {
    let value: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|error| format!("install stdout is not JSON: {error}"))?;
    if value.get("status").and_then(serde_json::Value::as_str) != Some("installed") {
        return Err("install stdout does not report status installed".to_owned());
    }
    let field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("install stdout has no usable field '{name}'"))
    };
    Ok(InstallReportSummary {
        install_root: field("install_root")?,
        data_root: field("data_root")?,
        state: field("state")?,
    })
}

fn read_state(
    reader: &dyn StateReader,
    step: JournalStep,
    label: &str,
    transitions: &mut Vec<Transition>,
    failure: &mut Option<String>,
) -> Option<WindivertState> {
    match reader.read() {
        Ok(state) => {
            transitions.push(Transition::new(step, state, unix_now_ms()));
            Some(state)
        }
        Err(message) => {
            set_failure(
                failure,
                format!(
                    "{label} WinDivert state read failed: {}",
                    sanitize(&message)
                ),
            );
            None
        }
    }
}

fn set_failure(failure: &mut Option<String>, message: impl Into<String>) {
    if failure.is_none() {
        let message = sanitize(&message.into());
        *failure = Some(if message.is_empty() {
            "unspecified failure".to_owned()
        } else {
            message
        });
    }
}

fn probe_failure(report: &ProbeReport) -> Option<String> {
    if report.timed_out {
        return Some(format!(
            "probe timed out after {} ms and was killed",
            report.wall_ms
        ));
    }
    if let Some(code) = report.exit_code {
        if code != 0 {
            return Some(format!("probe exited with code {code}"));
        }
    } else {
        return Some("probe ended without an exit code".to_owned());
    }
    if report.active_processes_at_close != 0 {
        return Some(format!(
            "probe left {} active process(es) at close",
            report.active_processes_at_close
        ));
    }
    if report.leftover_processes_terminated != 0 {
        return Some(format!(
            "probe leaked {} process(es); they were terminated",
            report.leftover_processes_terminated
        ));
    }
    None
}

impl Counters {
    fn apply(&mut self, report: &ProbeReport) {
        self.probe_exit_code = report.exit_code;
        self.probe_timed_out = report.timed_out;
        self.probe_killed = report.killed;
        self.leftover_processes_terminated = report.leftover_processes_terminated;
        self.active_processes_at_close = report.active_processes_at_close;
        self.total_processes = report.total_processes;
        self.probe_wall_ms = report.wall_ms;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
    use crate::evidence::{Outcome, StagingFactory, EVIDENCE_FINAL_FILE};
    use crate::hash::FileHasher;
    use crate::orchestrator::{
        run_live, run_preflight, ElevationCheck, LiveError, Ports, PreflightError, VerifierCheck,
    };
    use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
    use crate::spec::{Mode, WindowSpec};
    use crate::state::{StateReader, WindivertState};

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

    struct PanicHasher;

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
        fn read(&self) -> Result<WindivertState, String> {
            self.states
                .borrow_mut()
                .pop_front()
                .unwrap_or(Ok(WindivertState::Running))
        }
    }

    struct PanicState;

    impl StateReader for PanicState {
        fn read(&self) -> Result<WindivertState, String> {
            panic!("live must check elevation before reading state")
        }
    }

    struct FakeElevation(bool);

    impl ElevationCheck for FakeElevation {
        fn is_elevated(&self) -> Result<bool, String> {
            Ok(self.0)
        }
    }

    struct PanicElevation;

    impl ElevationCheck for PanicElevation {
        fn is_elevated(&self) -> Result<bool, String> {
            panic!("preflight must not check elevation")
        }
    }

    struct FakeCli {
        calls: RefCell<Vec<CliStep>>,
        fail_at: Option<CliStep>,
        timeout_at: Option<CliStep>,
        corrupt_install: bool,
    }

    const INSTALL_JSON: &str =
        "{\"status\":\"installed\",\"install_root\":\"C:/x\",\"data_root\":\"C:/y\",\"state\":\"running\"}";

    impl FakeCli {
        fn ok() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: false,
            }
        }

        fn failing(step: CliStep) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: Some(step),
                timeout_at: None,
                corrupt_install: false,
            }
        }

        fn timeout_at(step: CliStep) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: Some(step),
                corrupt_install: false,
            }
        }

        fn corrupt_install_report() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                fail_at: None,
                timeout_at: None,
                corrupt_install: true,
            }
        }

        fn calls(&self) -> Vec<CliStep> {
            self.calls.borrow().clone()
        }
    }

    impl CliRunner for FakeCli {
        fn run(&self, step: CliStep) -> Result<CliOutcome, CliError> {
            self.calls.borrow_mut().push(step);
            if self.fail_at == Some(step) {
                return Err(CliError {
                    step,
                    message: "fake failure".to_owned(),
                    timed_out: false,
                });
            }
            if self.timeout_at == Some(step) {
                return Err(CliError {
                    step,
                    message: "fake timeout; the job was terminated".to_owned(),
                    timed_out: true,
                });
            }
            Ok(CliOutcome {
                exit_code: 0,
                wall_ms: 1,
                stdout: if step == CliStep::Install {
                    if self.corrupt_install {
                        "not json".to_owned()
                    } else {
                        INSTALL_JSON.to_owned()
                    }
                } else {
                    String::new()
                },
                stderr: String::new(),
            })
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

    struct FakeProbe(ProbeReport);

    impl ProbeRunner for FakeProbe {
        fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
            Ok(self.0.clone())
        }
    }

    struct PlainStaging;

    impl StagingFactory for PlainStaging {
        fn open(
            &self,
            output: &Path,
            name: &str,
        ) -> Result<PathBuf, crate::evidence::EvidenceError> {
            match fs::symlink_metadata(output) {
                Ok(_) => return Err(crate::evidence::EvidenceError::from("output exists")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(output).map_err(|error| {
                        crate::evidence::EvidenceError::from(format!("{error}"))
                    })?;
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
            windivert_verifier: inputs.join("verify-windivert-package.ps1"),
            windivert_verifier_root: inputs.clone(),
            probe_timeout: Duration::from_secs(5),
            cli: inputs.join("adpi-cli.exe"),
            cli_sha256: HASH.to_owned(),
            command_timeout: Duration::from_secs(30),
            config_version: 4,
            filter_id: "filter-4".to_owned(),
            nonce: Some(NONCE.to_owned()),
        }
    }

    fn output_dir() -> PathBuf {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("adpi-window-orch-{}-{unique}", std::process::id()))
    }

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
    fn preflight_is_read_only_and_does_not_check_elevation() {
        let spec = spec(output_dir());
        let report = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &AcceptVerifier,
        )
        .expect("preflight");
        assert_eq!(report.windivert, WindivertState::Running);
        let _ = PanicElevation;
        assert!(!spec.output_dir.exists());
    }

    #[test]
    fn preflight_reports_a_hash_mismatch_before_touching_state() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(OTHER_HASH),
            &SequenceState::running(1),
            &AcceptVerifier,
        )
        .expect_err("mismatch");
        match error {
            PreflightError::Mismatch { label, .. } => assert_eq!(label, "candidate binary"),
            other => panic!("unexpected {other:?}"),
        }
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("elevation");
        assert_eq!(error, LiveError::ElevationRequired);
        assert!(!output.exists());
        assert!(cli.calls().is_empty());
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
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
        assert_eq!(outcome.evidence.counters.cli_commands, 4);
        assert_eq!(outcome.evidence.counters.cli_failures, 0);
        assert!(outcome.evidence.counters.total_processes >= 1);
        let install = outcome.evidence.install.as_ref().expect("install report");
        assert_eq!(install.install_root, "C:/x");
        assert_eq!(install.data_root, "C:/y");
        assert_eq!(install.state, "running");
        assert!(outcome.staging_dir.exists());
        let _ = fs::remove_dir_all(output);
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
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

    #[test]
    fn install_failure_still_uninstalls_for_rollback() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::failing(CliStep::Install);
        let probe = clean_probe();
        let hasher = FixedHasher(HASH);
        let state = SequenceState::running(3);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.final_path.is_none());
        assert_eq!(cli.calls(), vec![CliStep::Install, CliStep::Uninstall]);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("install failed"));
        let _ = fs::remove_dir_all(output);
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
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

    #[test]
    fn rejected_verifier_blocks_preflight() {
        let spec = spec(output_dir());
        let error = run_preflight(
            &spec,
            &FixedHasher(HASH),
            &SequenceState::running(1),
            &RejectVerifier,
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
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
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
        let _ = fs::remove_dir_all(output);
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome.evidence.counters.probe_timed_out);
        assert!(outcome.evidence.counters.probe_killed);
        assert!(outcome.pending_path.exists());
        assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
        let _ = fs::remove_dir_all(output);
    }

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
            Ok(WindivertState::Absent),
        ]);
        let hasher = FixedHasher(HASH);
        let elevation = FakeElevation(true);
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let ports = Ports {
            hasher: &hasher,
            state: &states,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let outcome = run_live(&spec, &ports, NONCE).expect("live");
        assert_eq!(outcome.evidence.outcome, Outcome::Fail);
        assert!(outcome
            .evidence
            .failure
            .as_deref()
            .expect("failure")
            .contains("before the window"));
        assert!(!outcome.staging_dir.join(EVIDENCE_FINAL_FILE).exists());
        let _ = fs::remove_dir_all(output);
    }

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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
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
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let error = run_live(&spec, &ports, NONCE).expect_err("existing output");
        assert!(matches!(error, LiveError::Staging(_)));
        assert!(cli.calls().is_empty());
        let _ = fs::remove_dir_all(output);
    }

    #[test]
    fn invalid_nonce_fails_before_staging() {
        let output = output_dir();
        let spec = spec(output.clone());
        let cli = FakeCli::ok();
        let probe = clean_probe();
        let hasher = PanicHasher;
        let state = SequenceState::running(1);
        let elevation = PanicElevation;
        let staging = PlainStaging;
        let verifier = AcceptVerifier;
        let ports = Ports {
            hasher: &hasher,
            state: &state,
            elevation: &elevation,
            verifier: &verifier,
            cli: &cli,
            probe: &probe,
            staging: &staging,
        };
        let error = run_live(&spec, &ports, "xyz").expect_err("nonce");
        assert!(matches!(error, LiveError::Evidence(_)));
        assert!(!output.exists());
    }
}
