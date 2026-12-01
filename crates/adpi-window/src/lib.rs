//! Live window orchestrator for AdaptiveDPI (phase 2).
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
//! 4. install/start/stop/uninstall through a narrow command seam, with every
//!    lifecycle report checked against the real `adpi-cli --json` document;
//! 5. one probe process inside a Windows job object with
//!    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, a bounded wait and job-accounting
//!    verification;
//! 6. restore of the journaled WinDivert service (start/stop for a foreign
//!    service, verified stop+delete for a window-created service on an
//!    Absent baseline) and
//!    pending evidence that is renamed to final (live) or to the dry-run
//!    artifact (rehearsal) only after successful cleanup.
//!
//! The live parse path exists only in the live-window build: the
//! `live-mode` feature plus debug assertions (see
//! [`spec::live_opt_in_available`]). Release packaging builds without the
//! feature and rejects a release feature build without assertions at compile
//! time, so no shipped binary can run live. A dry-run mode rehearses the same
//! sequence against in-process fakes without elevation, SCM, driver or
//! network. Driver-level execution stays behind two clean reviews and an
//! owner-present window; the default test suite uses fakes, temporary files
//! and harmless child processes.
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
pub mod controller;
#[cfg(feature = "live-mode")]
pub mod dry_run;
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
    parse_cli_error_document, CliError, CliErrorDocument, CliOutcome, CliRunner, CliStep,
    ProcessCliRunner, WINDIVERT_PACKAGE_ENV, WINDIVERT_VERIFIER_ENV,
};
pub use controller::{
    window_install_sys, ControllerIdentity, ControllerSource, ProductionController,
    CONTROLLER_MANIFEST_FILE,
};
#[cfg(windows)]
pub use elevation::TokenElevation;
#[cfg(windows)]
pub use evidence::ProtectedStaging;
pub use evidence::{
    CleanupObservation, CliCommandRecord, Counters, Evidence, EvidenceError, EvidenceStore,
    InstallReportSummary, JournalStep, Outcome, RunBinding, RunMode, StagingFactory, Transition,
    CLI_COMMAND_SEQUENCE, EVIDENCE_DRYRUN_DIGEST_FILE, EVIDENCE_DRYRUN_FILE,
    EVIDENCE_FINAL_DIGEST_FILE, EVIDENCE_FINAL_FILE, EVIDENCE_PENDING_FILE,
    EVIDENCE_SCHEMA_VERSION, STATUS_COMMAND_STEP,
};
pub use hash::FileHasher;
#[cfg(windows)]
pub use hash::{random_nonce, CngHasher};
#[cfg(windows)]
pub use job::JobProbeRunner;
#[cfg(feature = "live-mode")]
pub use orchestrator::run_dry_run;
#[cfg(windows)]
pub use orchestrator::ProductionInstallRecord;
#[cfg(windows)]
pub use orchestrator::ProductionVerifier;
pub use orchestrator::{
    parse_install_report, parse_uninstall_report, preflight_document, run_live, run_preflight,
    validated_install_paths, verify_state_document, verify_uninstall_document, ElevationCheck,
    InstallPaths, InstallRecordCheck, InstallRoots, LiveError, LiveOutcome, Ports, PreflightError,
    PreflightReport, ResidualEntries, TimeSource, VerifierCheck, WallClock,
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
    RestoreAction, RestoreOutcome, ServiceObservation, ServiceStartType, StateReader,
    StateRestorer, WindivertState, WINDIVERT_SERVICE_NAME,
};
pub use status::{
    parse_status_document, CliStatusSampler, StatusAttempt, StatusPoll, StatusSampler,
    StatusSnapshot, STATUS_SERVICE_NAME, STATUS_STATE_RUNNING,
};
pub use text::sanitize;
#[cfg(windows)]
pub use windivert_scm::{ScmRestorer, ScmStateReader};
