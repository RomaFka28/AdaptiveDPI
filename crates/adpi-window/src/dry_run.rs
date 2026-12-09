//! Test-only rehearsal of the live sequence (dry run).
//!
//! The dry run drives [`crate::orchestrator::run_dry_run`] with in-process
//! ports that answer like the real contract: the CLI documents match
//! `adpi-cli --json`, the status document matches `adpi-cli status --json`,
//! the WinDivert journal starts from a foreign running driver, and the probe
//! is this same binary in its harmless `--dry-run-probe` mode. Staging,
//! journaling, status parsing, job containment and evidence validation are
//! the production code paths. No elevation, SCM, driver, network or Cargo
//! access happens here.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::{CliError, CliOutcome, CliRunner, CliStep};
use crate::controller::{ControllerIdentity, ControllerSource};
use crate::evidence::{EvidenceError, StagingFactory};
use crate::hash::{CngHasher, FileHasher};
use crate::orchestrator::{
    run_dry_run, ElevationCheck, InstallRecordCheck, InstallRoots, LiveError, LiveOutcome, Ports,
    ResidualEntries, VerifierCheck, WallClock,
};
use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::spec::{WindowSpec, LIVE_DISABLED_MESSAGE};
use crate::state::{
    RestoreAction, RestoreOutcome, ServiceObservation, ServiceStartType, StateReader,
    StateRestorer, WindivertState, WINDIVERT_SERVICE_NAME,
};
use crate::text::{display_path, is_ascii_text};

/// Status configuration version used when the operator supplied no
/// expectation; the optional `--config-version` wins so the observed binding
/// can be rehearsed with any value.
fn config_version(spec: &WindowSpec) -> u64 {
    spec.config_version.unwrap_or(7)
}

/// Foreign WinDivert baseline the rehearsal journals and restores.
fn baseline() -> ServiceObservation {
    ServiceObservation {
        state: WindivertState::Running,
        start_type: ServiceStartType::System,
        image_path: Some("C:\\Windows\\System32\\drivers\\WinDivert64.sys".to_owned()),
        raw_start_type: Some(1),
    }
}

/// One status document shaped like the real service `status_json` output.
fn status_document(spec: &WindowSpec, direct: u64, packets: u64) -> String {
    serde_json::json!({
        "service": "AdaptiveDPI",
        "version": "0.1.0",
        "state": "running",
        "paused": false,
        "uptime_secs": 3,
        "domains": 1,
        "ipc_requests": 2,
        "windivert": "loaded",
        "pipeline": "attached",
        "applied": true,
        "fatal": false,
        "pipeline_version": 1,
        "skipped_rules": [],
        "selection": {"auto_switch": false, "domains": []},
        "config": {"storage": "file", "version": config_version(spec)},
        "maintenance_scope": "scm",
        "metrics": {
            "scope": "pipeline",
            "driver_composition": true,
            "snapshot": {
                "success": 4,
                "failure": 0,
                "fail_open": 0,
                "queue_drops": 0,
                "strategy_switches": 0,
                "latency": {"samples": 0, "window": 0, "p50_micros": 0, "p95_micros": 0, "max_micros": 0},
                "counters": {"pipeline.direct": direct, "pipeline.packets": packets}
            }
        }
    })
    .to_string()
}

/// Scripted CLI that answers with the real `adpi-cli --json` documents.
struct DryRunCli {
    spec: WindowSpec,
    status_calls: RefCell<u32>,
}

impl DryRunCli {
    fn new(spec: &WindowSpec) -> Self {
        Self {
            spec: spec.clone(),
            status_calls: RefCell::new(0),
        }
    }
}

impl CliRunner for DryRunCli {
    fn run(&self, step: CliStep, _timeout: Duration) -> Result<CliOutcome, CliError> {
        let stdout = match step {
            CliStep::Install => serde_json::json!({
                "status": "installed",
                "install_root": "C:/Program Files/AdaptiveDPI",
                "data_root": "C:/ProgramData/AdaptiveDPI",
                "state": "stopped",
            })
            .to_string(),
            CliStep::Start => serde_json::json!({"status": "ok", "state": "running"}).to_string(),
            CliStep::Stop => serde_json::json!({"status": "ok", "state": "stopped"}).to_string(),
            CliStep::Uninstall => serde_json::json!({
                "status": "uninstalled",
                "install_root": "C:/Program Files/AdaptiveDPI",
                "data_root": "C:/ProgramData/AdaptiveDPI",
            })
            .to_string(),
            CliStep::Status => {
                let mut calls = self.status_calls.borrow_mut();
                *calls = calls.saturating_add(1);
                if *calls == 1 {
                    status_document(&self.spec, 10, 11)
                } else {
                    status_document(&self.spec, 15, 13)
                }
            }
        };
        Ok(CliOutcome {
            exit_code: 0,
            wall_ms: 1,
            stdout,
            stderr: String::new(),
        })
    }
}

/// Scripted read-only state: install keeps the foreign driver, start keeps it
/// running, stop unloads it, and the restorer starts it again.
struct DryRunState {
    reads: RefCell<u32>,
}

impl StateReader for DryRunState {
    fn read(&self) -> Result<ServiceObservation, String> {
        let mut reads = self.reads.borrow_mut();
        *reads = reads.saturating_add(1);
        Ok(match *reads {
            3 => ServiceObservation {
                state: WindivertState::NotRunning,
                ..baseline()
            },
            _ => baseline(),
        })
    }
}

/// Restorer that reports the stop the window caused and starts the driver
/// again, exactly as `ScmRestorer` does with the journal.
struct DryRunRestorer;

impl StateRestorer for DryRunRestorer {
    fn restore(&self, baseline_observation: &ServiceObservation) -> Result<RestoreOutcome, String> {
        let stopped = ServiceObservation {
            state: WindivertState::NotRunning,
            ..baseline_observation.clone()
        };
        Ok(RestoreOutcome {
            service: WINDIVERT_SERVICE_NAME.to_owned(),
            action: RestoreAction::Start,
            before: stopped,
            after: baseline_observation.clone(),
            attempts: 2,
            error: None,
        })
    }
}

/// Probe runner that executes this binary in its harmless helper mode inside
/// the production job object.
struct DryRunProbe;

impl ProbeRunner for DryRunProbe {
    fn run(&self, _request: &ProbeRequest) -> Result<ProbeReport, String> {
        let helper = std::env::current_exe()
            .map_err(|error| format!("cannot locate the dry-run helper: {error}"))?;
        let request = ProbeRequest {
            program: helper,
            args: vec![DRY_RUN_PROBE_ARG.to_owned()],
            timeout: Duration::from_secs(10),
        };
        #[cfg(windows)]
        {
            crate::job::JobProbeRunner.run(&request)
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            Err("the dry-run probe helper requires Windows job objects".to_owned())
        }
    }
}

/// Hidden helper argument: print one line and exit 0.
pub const DRY_RUN_PROBE_ARG: &str = "--dry-run-probe";

/// True when the process was started as the dry-run probe helper.
#[must_use]
pub fn is_probe_helper(args: &[String]) -> bool {
    args.len() == 1 && args[0] == DRY_RUN_PROBE_ARG
}

/// Runs the helper body.
pub fn probe_helper_main() {
    // The probe runs inside the production job object; a closed pipe must
    // not abort it with a panic.
    let mut stdout = std::io::stdout();
    let _ = std::io::Write::write_all(&mut stdout, b"adpi-window dry-run probe: ok\n");
    let _ = std::io::Write::flush(&mut stdout);
}

/// Staging factory for a non-elevated rehearsal: exclusive plain directories,
/// no ACL change.
struct DryRunStaging;

impl StagingFactory for DryRunStaging {
    fn open(&self, output_dir: &Path, name: &str) -> Result<PathBuf, EvidenceError> {
        match fs::symlink_metadata(output_dir) {
            Ok(_) => {
                return Err(EvidenceError::from(
                    "the dry-run output directory already exists",
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(output_dir).map_err(|error| {
                    EvidenceError::from(format!(
                        "cannot create the dry-run output directory: {error}"
                    ))
                })?;
            }
            Err(error) => {
                return Err(EvidenceError::from(format!(
                    "cannot inspect the dry-run output directory: {error}"
                )))
            }
        }
        let staging = output_dir.join(name);
        fs::create_dir(&staging).map_err(|error| {
            EvidenceError::from(format!(
                "cannot create the dry-run staging directory: {error}"
            ))
        })?;
        Ok(staging)
    }
}

struct DryRunElevation;
impl ElevationCheck for DryRunElevation {
    fn is_elevated(&self) -> Result<bool, String> {
        Ok(false)
    }
}

struct DryRunVerifier;
impl VerifierCheck for DryRunVerifier {
    fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
        Ok(script.to_path_buf())
    }
}

/// Rehearsed controller identity. The executable path and SHA-256 are the
/// real running binary, but there is no staged `hashes.json` manifest in a
/// dry run: the manifest digest stays a placeholder and the package hashes
/// follow the run spec, so the attestation gate is only rehearsed. Evidence
/// must not be read as proof of a real manifest or real package pins.
struct DryRunController {
    path: String,
    sha256: String,
    commit: String,
    cli_sha256: String,
    binary_sha256: String,
}

impl ControllerSource for DryRunController {
    fn identity(&self) -> Result<ControllerIdentity, String> {
        Ok(ControllerIdentity {
            path: self.path.clone(),
            sha256: self.sha256.clone(),
            manifest_sha256: "bb".repeat(32),
            manifest_commit: self.commit.clone(),
            manifest_cli_sha256: self.cli_sha256.clone(),
            manifest_binary_sha256: self.binary_sha256.clone(),
        })
    }
}

struct DryRunRecord;
impl InstallRecordCheck for DryRunRecord {
    fn is_installed(&self) -> Result<bool, String> {
        Ok(false)
    }

    fn inspect_roots(&self) -> Result<InstallRoots, String> {
        Ok(InstallRoots::default())
    }

    fn residual_entries(&self) -> Result<ResidualEntries, String> {
        Ok(ResidualEntries::default())
    }
}

/// Runs one complete dry-run window.
///
/// # Errors
///
/// Returns [LiveError] when the mode is wrong, the build does not carry the
/// live-mode capability, or staging/evidence cannot be written.
pub fn run(spec: &WindowSpec, nonce: &str) -> Result<LiveOutcome, LiveError> {
    if !crate::spec::live_opt_in_available() {
        return Err(LiveError::LiveDisabled(LIVE_DISABLED_MESSAGE.to_owned()));
    }
    let cli = DryRunCli::new(spec);
    let status = crate::status::CliStatusSampler::new(&cli, spec.command_timeout);
    let state = DryRunState {
        reads: RefCell::new(0),
    };
    let restorer = DryRunRestorer;
    let probe = DryRunProbe;
    let elevation = DryRunElevation;
    let verifier = DryRunVerifier;
    let record = DryRunRecord;
    let hasher = CngHasher;
    let clock = WallClock;
    let staging = DryRunStaging;
    let executable = std::env::current_exe().map_err(|error| {
        LiveError::Evidence(format!("cannot locate the dry-run controller: {error}"))
    })?;
    let path = display_path(&executable);
    if !is_ascii_text(&path) || path.is_empty() {
        return Err(LiveError::Evidence(
            "the dry-run controller executable path is not ASCII text".to_owned(),
        ));
    }
    let sha256 = CngHasher.sha256_file(&executable).map_err(|error| {
        LiveError::Evidence(format!("cannot hash the dry-run controller: {error}"))
    })?;
    let controller = DryRunController {
        path,
        sha256,
        commit: spec.commit.clone(),
        cli_sha256: spec.cli_sha256.clone(),
        binary_sha256: spec.binary_sha256.clone(),
    };
    let adpi_reader = FixedState(ServiceObservation::new(WindivertState::Absent));
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &adpi_reader,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status,
        restore: &restorer,
        record: &record,
        clock: &clock,
        staging: &staging,
        controller: &controller,
    };
    run_dry_run(spec, &ports, nonce)
}

struct FixedState(ServiceObservation);
impl StateReader for FixedState {
    fn read(&self) -> Result<ServiceObservation, String> {
        Ok(self.0.clone())
    }
}
