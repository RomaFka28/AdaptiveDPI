//! Command-line entrypoint for the live window orchestrator.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use adpi_window::{
    discover_repository_root, parse, sanitize, Invocation, LiveError, Mode, WindowSpec, ENV_PREFIX,
};

const EXIT_USAGE: u8 = 2;
const EXIT_PREFLIGHT: u8 = 3;
const EXIT_WINDOW: u8 = 4;
const EXIT_ELEVATION: u8 = 5;
/// Preflight ran successfully but the machine is not ready for a window.
const EXIT_NOT_READY: u8 = 6;

const USAGE: &str = "\
adpi-window - one AdaptiveDPI live maintenance window

Usage:
  adpi-window [--mode preflight|live|dry-run] [options]

Required values (flag or ADPI_WINDOW_* environment variable):
  --window-id <token>             1..64 bytes, [A-Za-z0-9_-]
  --commit <40 hex>               candidate Git commit
  --binary <absolute path>        prebuilt candidate service binary
  --binary-sha256 <64 hex>        pinned SHA-256 of the candidate binary
  --windivert-zip <absolute path> official WinDivert ZIP
  --windivert-zip-sha256 <64 hex> pinned SHA-256 of the ZIP
  --output-dir <absolute path>    fresh directory for the protected staging tree
  --probe <absolute path>         prebuilt probe in an admin-protected directory
  --probe-sha256 <64 hex>         pinned SHA-256 of the probe
  --probe-arg <text>              repeatable; at least one required; printable
                                  ASCII, up to 16 args of 256 bytes each
  --probe-timeout-ms <ms>         100..600000
  --windivert-verifier <path>     validated verifier script in the CLI directory
  --windivert-verifier-root <dir> must be the CLI directory (canonical)
  --cli <absolute path>           prebuilt adpi-cli binary
  --cli-sha256 <64 hex>           pinned SHA-256 of the CLI
  --command-timeout-ms <ms>       1000..600000 per CLI command
  --config-version <number>       optional expected configuration version; the
                                  live gate binds the version observed in status
  --filter-id <token>             optional expected filter id; bound only when
                                  the status document reports one

Optional:
  --nonce <32 hex>                per-run nonce; live generates one when absent
  --help                          print this text

Modes:
  preflight (default)  read-only: hashes, official ZIP anchor, protected CLI
                       and probe locations, install config validity, repository
                       containment, elevation report, service state, install
                       record and output-dir freshness
  live                 full owner-present window: elevation, install, start,
                       status poll, probe, stop, restore, evidence. Rejected by
                       a packaging-only binary; requires the live-window build
                       (live-mode feature plus debug assertions) and
                       ADPI_WINDOW_ALLOW_LIVE=1
  dry-run              test-only rehearsal of the live sequence against
                       in-process fakes and this binary as the probe helper; no
                       elevation, SCM, driver or network. Same build gate

Preflight prints a JSON document with `ready` and `elevated` flags and exits
6 when a readiness condition fails (existing output directory, install/data
root residue, install record or AdaptiveDPI service). Elevation is reported, never required: a
non-elevated shell still prints ready=true and exits 0, while live refuses a
non-elevated token separately. Other diagnostics use exit 2 (arguments, a
packaging-only build rejecting live/dry-run, or no discoverable repository
checkout), 3 (preflight read, hash or path error; untrusted verifier or
protected root; official ZIP anchor mismatch; unprotected probe location;
invalid install config or source), 5 (live elevation) and 4 (failed window).
A live pass publishes evidence.final.json (mode live); a dry-run pass
publishes evidence.dryrun.json (mode dry-run), never as final; a failed
window leaves the pending document only.

All paths must be absolute, ASCII and outside the repository. The output
directory must not exist; it is created exclusively with a protected DACL.
The live mode
does not build anything and never runs Cargo. Dry-run writes the same
pending evidence but publishes a distinct dry-run artifact, never final,
and uses in-process fakes: it is a rehearsal, not a driver test. The probe
runs in a Windows job object with kill-on-close; pending evidence is
published only after successful cleanup. The probe must live in an admin-protected location
(owner SYSTEM/Administrators/TrustedInstaller, no operator write ACE, e.g.
C:/Windows/System32/curl.exe) with every ancestor protected the same way;
a user-writable probe is rejected before any side effect.
";

/// Exit code for a completed preflight document.
fn preflight_exit_code(report: &adpi_window::PreflightReport) -> ExitCode {
    if report.ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_NOT_READY)
    }
}

/// Writes to a stream and ignores a closed pipe: a reader that exits early
/// must not turn a completed window into a panic and exit 101.
fn write_stream(mut stream: impl std::io::Write, text: &str) {
    let _ = stream.write_all(text.as_bytes());
    let _ = stream.flush();
}

fn main() -> ExitCode {
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<String> = match raw
        .into_iter()
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(args) => args,
        Err(_) => {
            write_stream(
                std::io::stderr(),
                "adpi-window: an argument is not valid Unicode\n",
            );
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match run(&args) {
        Ok(code) => code,
        Err(failure) => {
            write_stream(
                std::io::stderr(),
                &format!("adpi-window: {}\n", sanitize(&failure.message)),
            );
            ExitCode::from(failure.code)
        }
    }
}

struct CliFailure {
    code: u8,
    message: String,
}

impl CliFailure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, CliFailure> {
    // Hidden dry-run probe helper: the rehearsal runs this binary inside the
    // production job object. It prints one line and exits 0 before any
    // argument parsing, hashing or staging.
    #[cfg(feature = "live-mode")]
    if adpi_window::dry_run::is_probe_helper(args) {
        adpi_window::dry_run::probe_helper_main();
        return Ok(ExitCode::SUCCESS);
    }
    let environment = window_environment()?;
    let working_directory = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("adpi-window.exe"));
    let repository_root = discover_repository_root(&working_directory, &executable);

    let invocation = parse(args, &environment, repository_root.as_deref())
        .map_err(|error| CliFailure::new(EXIT_USAGE, error.message().to_owned()))?;
    match invocation {
        Invocation::Help => {
            write_stream(std::io::stdout(), USAGE);
            Ok(ExitCode::SUCCESS)
        }
        Invocation::Run(spec) => execute(&spec),
    }
}

fn window_environment() -> Result<BTreeMap<String, String>, CliFailure> {
    let mut values = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let Ok(key) = key.into_string() else {
            continue;
        };
        if !key.starts_with(ENV_PREFIX) {
            continue;
        }
        let value = value.into_string().map_err(|_| {
            CliFailure::new(
                EXIT_USAGE,
                format!("environment variable {key} is not valid Unicode"),
            )
        })?;
        values.insert(key, value);
    }
    Ok(values)
}

#[cfg(windows)]
fn execute(spec: &WindowSpec) -> Result<ExitCode, CliFailure> {
    use adpi_window::{
        preflight_document, run_live, run_preflight, window_install_sys, CliStatusSampler,
        CngHasher, JobProbeRunner, Ports, ProcessCliRunner, ProductionController,
        ProductionInstallRecord, ProtectedStaging, ScmRestorer, ScmStateReader, TokenElevation,
        WallClock,
    };

    let hasher = CngHasher;
    let state = ScmStateReader::windivert();
    let adpi_state = ScmStateReader::new(adpi_window::STATUS_SERVICE_NAME);
    let elevation = TokenElevation;
    let verifier = adpi_window::ProductionVerifier;
    let record = ProductionInstallRecord;
    let clock = WallClock;

    if spec.mode == Mode::Preflight {
        let report = run_preflight(
            spec,
            &hasher,
            &state,
            &adpi_state,
            &elevation,
            &verifier,
            &record,
        )
        .map_err(|error| CliFailure::new(EXIT_PREFLIGHT, error.to_string()))?;
        let document = preflight_document(spec, &report);
        write_stream(std::io::stdout(), &format!("{document}\n"));
        return Ok(preflight_exit_code(&report));
    }

    let nonce = match &spec.nonce {
        Some(nonce) => nonce.clone(),
        None => {
            adpi_window::random_nonce().map_err(|message| CliFailure::new(EXIT_WINDOW, message))?
        }
    };
    #[cfg(feature = "live-mode")]
    if spec.is_dry_run() {
        let outcome = adpi_window::dry_run::run(spec, &nonce).map_err(map_live_error)?;
        print_live_summary(spec, &nonce, &outcome);
        return Ok(if outcome.evidence.outcome == adpi_window::Outcome::Pass {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(EXIT_WINDOW)
        });
    }
    let install_paths = adpi_window::validated_install_paths(spec)
        .map_err(|error| CliFailure::new(EXIT_PREFLIGHT, error.to_string()))?;
    let cli = ProcessCliRunner::new(
        spec.cli.clone(),
        install_paths.cli_dir,
        spec.windivert_zip.clone(),
        install_paths.verifier,
    );
    let elevation = TokenElevation;
    let probe = JobProbeRunner;
    let status_sampler = CliStatusSampler::new(&cli, spec.command_timeout);
    // The verified delete path needs the canonical window install-root SYS:
    // only a service pointing at this file may be removed for an Absent
    // baseline. A foreign service never matches and is refused untouched.
    let window_sys =
        window_install_sys().map_err(|error| CliFailure::new(EXIT_PREFLIGHT, error))?;
    let restore = ScmRestorer::windivert(spec.command_timeout).with_window_sys(window_sys);
    let staging = ProtectedStaging;
    let controller = ProductionController { hasher: &hasher };
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        adpi_state: &adpi_state,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status_sampler,
        restore: &restore,
        record: &record,
        clock: &clock,
        staging: &staging,
        controller: &controller,
    };
    let outcome = run_live(spec, &ports, &nonce).map_err(map_live_error)?;
    print_live_summary(spec, &nonce, &outcome);
    if outcome.evidence.outcome == adpi_window::Outcome::Pass {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(EXIT_WINDOW))
    }
}

/// Prints the machine-readable result of one executed window.
///
/// The document names the evidence path (final only for a pass), the outcome,
/// the observed configuration/filter binding and the restore action, so an
/// operator never has to open the evidence file to learn what happened.
fn print_live_summary(spec: &WindowSpec, nonce: &str, outcome: &adpi_window::LiveOutcome) {
    let evidence_path = outcome.final_path.as_ref().unwrap_or(&outcome.pending_path);
    let summary = serde_json::json!({
        "schema_version": 1,
        "mode": spec.mode.as_str(),
        "window_id": spec.window_id,
        "nonce": nonce,
        "outcome": outcome.evidence.outcome.as_str(),
        "evidence": sanitize(&evidence_path.display().to_string()),
        "config_version": outcome.evidence.config_version,
        "filter_id": outcome.evidence.filter_id,
        "restore_action": outcome.evidence.restore.as_ref().map(|restore| restore.action.as_str()),
        "probe_exit_code": outcome.evidence.counters.probe_exit_code,
        "probe_timed_out": outcome.evidence.counters.probe_timed_out,
        "active_processes_at_close": outcome.evidence.counters.active_processes_at_close,
        "failure": outcome.evidence.failure,
    });
    write_stream(std::io::stdout(), &format!("{summary}\n"));
}

#[cfg(windows)]
fn map_live_error(error: LiveError) -> CliFailure {
    // A completed preflight that reports `ready=false` is not a read error:
    // it exits 6 (not ready), distinct from exit 3 for hash/path/anchor
    // failures, so the runbook can tell "fix the machine" from
    // "fix the inputs".
    if error.is_not_ready() {
        return CliFailure::new(EXIT_NOT_READY, error.to_string());
    }
    match error {
        LiveError::ElevationRequired | LiveError::Elevation(_) => {
            CliFailure::new(EXIT_ELEVATION, error.to_string())
        }
        LiveError::Preflight(_) => CliFailure::new(EXIT_PREFLIGHT, error.to_string()),
        LiveError::Staging(_) | LiveError::Evidence(_) => {
            CliFailure::new(EXIT_WINDOW, error.to_string())
        }
        LiveError::LiveDisabled(_) => CliFailure::new(EXIT_USAGE, error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::{map_live_error, preflight_exit_code, EXIT_NOT_READY, EXIT_USAGE};
    // `run` is only exercised by the packaging-only rejection test below.
    // A live-mode build accepts --mode live, so that test must not run there.
    #[cfg(not(feature = "live-mode"))]
    use super::run;
    use adpi_window::{
        preflight_document, run_preflight, ElevationCheck, FileHasher, InstallRecordCheck,
        InstallRoots, Mode, PreflightReport, ResidualEntries, ServiceObservation, StateReader,
        VerifierCheck, WindivertState, WindowSpec,
    };
    use std::path::{Path, PathBuf};

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[test]
    fn not_ready_preflight_has_a_distinct_exit_code() {
        let observation = ServiceObservation::new(WindivertState::Running);
        let mut report = PreflightReport {
            windivert: observation,
            pre_existing_install: false,
            output_dir_exists: false,
            install_root_exists: false,
            data_root_exists: false,
            adpi_service: WindivertState::Absent,
            elevated: true,
            ready: true,
            not_ready_reason: None,
            observed_unix_ms: 1,
        };
        assert_eq!(preflight_exit_code(&report), ExitCode::SUCCESS);
        report.ready = false;
        report.not_ready_reason = Some("output directory already exists".to_owned());
        assert_eq!(preflight_exit_code(&report), ExitCode::from(EXIT_NOT_READY));
        assert_ne!(EXIT_NOT_READY, EXIT_USAGE);
    }

    #[test]
    fn live_error_exit_codes_separate_not_ready_from_preflight_failures() {
        use adpi_window::{LiveError, PreflightError};
        // A completed preflight with ready=false exits 6 (fix the machine),
        // while hash/path/anchor failures exit 3 (fix the inputs).
        let not_ready = LiveError::Preflight(PreflightError::NotReady("busy".to_owned()));
        assert_eq!(map_live_error(not_ready).code, super::EXIT_NOT_READY);
        let bad_path = LiveError::Preflight(PreflightError::Path("bad".to_owned()));
        assert_eq!(map_live_error(bad_path).code, super::EXIT_PREFLIGHT);
        let no_elevation = LiveError::ElevationRequired;
        assert_eq!(map_live_error(no_elevation).code, super::EXIT_ELEVATION);
    }

    struct FixedHasher;

    impl FileHasher for FixedHasher {
        fn sha256_file(&self, _path: &Path) -> Result<String, String> {
            Ok(HASH.to_owned())
        }
    }

    struct FixedState(WindivertState);

    impl StateReader for FixedState {
        fn read(&self) -> Result<ServiceObservation, String> {
            Ok(ServiceObservation::new(self.0))
        }
    }

    struct NotElevated;

    impl ElevationCheck for NotElevated {
        fn is_elevated(&self) -> Result<bool, String> {
            Ok(false)
        }
    }

    struct AcceptInputs;

    impl VerifierCheck for AcceptInputs {
        fn check(&self, script: &Path, _root: &Path) -> Result<PathBuf, String> {
            Ok(script.to_path_buf())
        }
    }

    struct Record(bool);

    impl InstallRecordCheck for Record {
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

    /// The full preflight chain with injected ports: document, readiness and
    /// the CLI exit code the operator sees. No SCM, elevation, driver or
    /// network access; only temporary files are hashed.
    fn preflight_with_ports(installed: bool) -> (serde_json::Value, ExitCode) {
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "adpi-window-cli-preflight-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("input dir");
        for name in [
            "adpi-service.exe",
            "WinDivert.zip",
            "probe.exe",
            "adpi-cli.exe",
            "verify-windivert-package.ps1",
        ] {
            std::fs::write(dir.join(name), b"fake input").expect("fake input");
        }
        std::fs::write(
            dir.join("service.toml"),
            include_str!("../../../config/service.toml"),
        )
        .expect("service config");
        std::fs::write(
            dir.join("domains.toml"),
            include_str!("../../../config/domains.toml"),
        )
        .expect("domains config");
        std::fs::write(
            dir.join("strategies.toml"),
            include_str!("../../../config/strategies.toml"),
        )
        .expect("strategies config");
        let spec = WindowSpec {
            mode: Mode::Preflight,
            window_id: "window-cli".to_owned(),
            commit: "01".repeat(20),
            binary: dir.join("adpi-service.exe"),
            binary_sha256: HASH.to_owned(),
            windivert_zip: dir.join("WinDivert.zip"),
            windivert_zip_sha256: HASH.to_owned(),
            output_dir: dir.join("out"),
            probe: dir.join("probe.exe"),
            probe_sha256: HASH.to_owned(),
            probe_args: vec!["--proto".to_owned(), "=https".to_owned()],
            windivert_verifier: dir.join("verify-windivert-package.ps1"),
            windivert_verifier_root: dir.clone(),
            probe_timeout: std::time::Duration::from_secs(5),
            cli: dir.join("adpi-cli.exe"),
            cli_sha256: HASH.to_owned(),
            command_timeout: std::time::Duration::from_secs(30),
            config_version: Some(4),
            filter_id: Some("filter-4".to_owned()),
            nonce: None,
        };
        let report = run_preflight(
            &spec,
            &FixedHasher,
            &FixedState(WindivertState::Running),
            &FixedState(WindivertState::Absent),
            &NotElevated,
            &AcceptInputs,
            &Record(installed),
        )
        .expect("preflight");
        let document = preflight_document(&spec, &report);
        let code = preflight_exit_code(&report);
        let _ = std::fs::remove_dir_all(&dir);
        (document, code)
    }

    #[test]
    fn end_to_end_preflight_maps_ready_to_zero_and_not_ready_to_six() {
        let (document, code) = preflight_with_ports(false);
        assert_eq!(document["ready"], true);
        assert_eq!(document["mode"], "preflight");
        assert_eq!(code, ExitCode::SUCCESS);

        let (document, code) = preflight_with_ports(true);
        assert_eq!(document["ready"], false);
        assert!(document["not_ready_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("install record")));
        assert_eq!(code, ExitCode::from(EXIT_NOT_READY));
    }

    /// `--mode live` fails closed at the CLI entry: parse rejects it before
    /// any hashing, staging, elevation check or child process, with the
    /// precise phase-2 message. The debug-only opt-in variable is absent
    /// here, so this is the release behavior too: no install, start,
    /// status, probe, stop or uninstall call can occur.
    #[cfg(not(feature = "live-mode"))]
    #[test]
    fn live_is_rejected_before_any_side_effect() {
        let dir =
            std::env::temp_dir().join(format!("adpi-window-live-reject-{}", std::process::id()));
        // A process id can be reused after an earlier panicked run left files
        // behind; start from a clean directory so the parse path is identical
        // on every run.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let file = |name: &str| dir.join(name).display().to_string();
        let hex = "aa".repeat(32);
        let args = vec![
            "--mode".to_owned(),
            "live".to_owned(),
            "--window-id".to_owned(),
            "window-1".to_owned(),
            "--commit".to_owned(),
            "01".repeat(20),
            "--binary".to_owned(),
            file("adpi-service.exe"),
            "--binary-sha256".to_owned(),
            hex.clone(),
            "--windivert-zip".to_owned(),
            file("WinDivert.zip"),
            "--windivert-zip-sha256".to_owned(),
            hex.clone(),
            "--output-dir".to_owned(),
            file("out"),
            "--probe".to_owned(),
            file("probe.exe"),
            "--probe-sha256".to_owned(),
            hex.clone(),
            "--probe-arg".to_owned(),
            "--proto".to_owned(),
            "--probe-timeout-ms".to_owned(),
            "5000".to_owned(),
            "--windivert-verifier".to_owned(),
            file("verify-windivert-package.ps1"),
            "--windivert-verifier-root".to_owned(),
            file("verifier-root"),
            "--cli".to_owned(),
            file("adpi-cli.exe"),
            "--cli-sha256".to_owned(),
            hex.clone(),
            "--command-timeout-ms".to_owned(),
            "30000".to_owned(),
            "--config-version".to_owned(),
            "7".to_owned(),
            "--filter-id".to_owned(),
            "filter-1".to_owned(),
        ];
        let error = run(&args).expect_err("live is disabled");
        assert_eq!(error.code, EXIT_USAGE);
        assert_eq!(error.message, adpi_window::spec::LIVE_DISABLED_MESSAGE);
        assert!(!dir.join("out").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(not(windows))]
fn execute(_spec: &WindowSpec) -> Result<ExitCode, CliFailure> {
    Err(CliFailure::new(
        EXIT_WINDOW,
        "adpi-window requires Windows; this build cannot orchestrate a window",
    ))
}
