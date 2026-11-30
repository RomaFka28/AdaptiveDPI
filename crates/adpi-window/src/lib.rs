//! Phase-1 live window orchestrator for AdaptiveDPI.
//!
//! The crate prepares and, in `live` mode, runs one controlled maintenance
//! window around the prebuilt `adpi-cli` binary:
//!
//! 1. strict argument and environment validation (including repository
//!    containment; no discoverable checkout refuses to run);
//! 2. read-only preflight (hashes, containment, a reported-but-not-required
//!    elevation, install-record/install-root/data-root/service/output-dir
//!    readiness, current WinDivert state);
//! 3. exclusive protected staging with a first CreateNew pending checkpoint;
//!    later checkpoints rewrite the pending file;
//! 4. install/start/stop/uninstall through a narrow command seam;
//! 5. one probe process inside a Windows job object with
//!    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, a bounded wait and job-accounting
//!    verification;
//! 6. pending evidence that is renamed to final only after successful cleanup.
//!
//! Phase 1 deliberately contains no network checks and no automatic repair of
//! a changed foreign WinDivert state: a mismatch is recorded and the window
//! fails closed. Real driver, SCM and elevation paths stay behind the approved
//! live window; the default test suite uses fakes, temporary files and
//! harmless child processes.
//!
//! `unsafe` is denied crate-wide and allowed only in the modules that call
//! Win32 directly.

#![deny(unsafe_code)]
#![warn(missing_docs)]

// The live parse path is a test-only capability. Release packaging never
// enables the feature; this makes `--features live-mode --release` fail at
// compile time instead of shipping an elevated window entrypoint.
#[cfg(all(feature = "live-mode", not(debug_assertions)))]
compile_error!("live-mode is a test-only feature; release packaging must not enable it");

pub mod cli;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod elevation;
pub mod evidence;
#[allow(unsafe_code)]
pub mod hash;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod job;
pub mod orchestrator;
pub mod probe;
pub mod spec;
pub mod state;
pub mod status;
pub mod text;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windivert_scm;

pub use cli::{
    CliError, CliOutcome, CliRunner, CliStep, ProcessCliRunner, WINDIVERT_PACKAGE_ENV,
    WINDIVERT_VERIFIER_ENV,
};
#[cfg(windows)]
pub use elevation::TokenElevation;
#[cfg(windows)]
pub use evidence::ProtectedStaging;
pub use evidence::{
    CliCommandRecord, Counters, Evidence, EvidenceError, EvidenceStore, InstallReportSummary,
    JournalStep, Outcome, RunBinding, StagingFactory, Transition, CLI_COMMAND_SEQUENCE,
    EVIDENCE_FINAL_DIGEST_FILE, EVIDENCE_FINAL_FILE, EVIDENCE_PENDING_FILE,
    EVIDENCE_SCHEMA_VERSION, STATUS_COMMAND_STEP,
};
pub use hash::FileHasher;
#[cfg(windows)]
pub use hash::{random_nonce, CngHasher};
#[cfg(windows)]
pub use job::JobProbeRunner;
#[cfg(windows)]
pub use orchestrator::ProductionInstallRecord;
#[cfg(windows)]
pub use orchestrator::ProductionVerifier;
pub use orchestrator::{
    preflight_document, run_live, run_preflight, validated_install_paths, ElevationCheck,
    InstallPaths, InstallRecordCheck, InstallRoots, LiveError, LiveOutcome, Ports, PreflightError,
    PreflightReport, TimeSource, VerifierCheck, WallClock,
};
pub use probe::{ProbeReport, ProbeRequest, ProbeRunner};
pub use spec::{
    check_use_path, discover_repository_root, live_opt_in_available, parse, revalidate_use_path,
    validate_probe_args, ArgError, Invocation, Mode, WindowSpec, COMMIT_HEX_LEN, ENV_PREFIX,
    HASH_HEX_LEN, LIVE_DISABLED_MESSAGE, LIVE_OPT_IN_ENV, MAX_COMMAND_TIMEOUT_MS, MAX_PROBE_ARGS,
    MAX_PROBE_ARG_BYTES, MAX_WINDOW_ID_BYTES, MIN_COMMAND_TIMEOUT_MS, MIN_PROBE_TIMEOUT_MS,
    NONCE_HEX_LEN, PROBE_ARGS_ENV,
};
pub use state::{
    ServiceObservation, ServiceStartType, StateReader, WindivertState, WINDIVERT_SERVICE_NAME,
};
pub use status::{
    CliStatusSampler, StatusAttempt, StatusPoll, StatusSampler, StatusSnapshot,
    STATUS_SERVICE_NAME, STATUS_STATE_RUNNING,
};
pub use text::sanitize;
#[cfg(windows)]
pub use windivert_scm::ScmStateReader;
