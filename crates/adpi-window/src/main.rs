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

const USAGE: &str = "\
adpi-window - one AdaptiveDPI live maintenance window

Usage:
  adpi-window [--mode preflight|live] [options]

Required values (flag or ADPI_WINDOW_* environment variable):
  --window-id <token>             1..64 bytes, [A-Za-z0-9_-]
  --commit <40 hex>               candidate Git commit
  --binary <absolute path>        prebuilt candidate service binary
  --binary-sha256 <64 hex>        pinned SHA-256 of the candidate binary
  --windivert-zip <absolute path> official WinDivert ZIP
  --windivert-zip-sha256 <64 hex> pinned SHA-256 of the ZIP
  --output-dir <absolute path>    fresh directory for the protected staging tree
  --probe <absolute path>         prebuilt probe binary
  --probe-sha256 <64 hex>         pinned SHA-256 of the probe
  --probe-arg <text>              repeatable; at least one required; printable
                                  ASCII, up to 16 args of 256 bytes each
  --probe-timeout-ms <ms>         100..600000
  --windivert-verifier <path>     validated verifier script in the CLI directory
  --windivert-verifier-root <dir> must be the CLI directory (canonical)
  --cli <absolute path>           prebuilt adpi-cli binary
  --cli-sha256 <64 hex>           pinned SHA-256 of the CLI
  --command-timeout-ms <ms>       1000..600000 per CLI command
  --config-version <number>       configuration version recorded in evidence
  --filter-id <token>             1..64 bytes, [A-Za-z0-9._:-]

Optional:
  --nonce <32 hex>                per-run nonce; live generates one when absent
  --help                          print this text

Modes:
  preflight (default)  read-only: hashes, paths, install record and WinDivert state
  live                 disabled until phase 2; preflight only

All paths must be absolute, ASCII and outside the repository. The output
directory must not exist; it is created exclusively with a protected DACL.
The live mode
does not build anything and never runs Cargo. The probe runs in a Windows job
object with kill-on-close; pending evidence is published as final only after
successful cleanup.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(failure) => {
            eprintln!("adpi-window: {}", sanitize(&failure.message));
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
    let environment = window_environment()?;
    let working_directory = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("adpi-window.exe"));
    let repository_root = discover_repository_root(&working_directory, &executable);

    let invocation = parse(args, &environment, repository_root.as_deref())
        .map_err(|error| CliFailure::new(EXIT_USAGE, error.message().to_owned()))?;
    match invocation {
        Invocation::Help => {
            print!("{USAGE}");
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
        run_live, run_preflight, CliStatusSampler, CngHasher, JobProbeRunner, Ports,
        ProcessCliRunner, ProductionInstallRecord, ProtectedStaging, ScmStateReader,
        TokenElevation,
    };

    let hasher = CngHasher;
    let state = ScmStateReader::windivert();
    let verifier = adpi_window::ProductionVerifier;
    let record = ProductionInstallRecord;

    if spec.mode == Mode::Preflight {
        let report = run_preflight(spec, &hasher, &state, &verifier, &record)
            .map_err(|error| CliFailure::new(EXIT_PREFLIGHT, error.to_string()))?;
        let document = serde_json::json!({
            "schema_version": 1,
            "mode": "preflight",
            "window_id": spec.window_id,
            "commit": spec.commit,
            "windivert": report.windivert.as_str(),
            "observed_unix_ms": report.observed_unix_ms,
            "binary_sha256": spec.binary_sha256,
            "windivert_zip_sha256": spec.windivert_zip_sha256,
            "probe_sha256": spec.probe_sha256,
            "cli_sha256": spec.cli_sha256,
            "transitions": [{
                "step": "pre_window",
                "windivert": report.windivert.as_str(),
                "unix_ms": report.observed_unix_ms,
            }],
        });
        println!("{document}");
        return Ok(ExitCode::SUCCESS);
    }

    let nonce = match &spec.nonce {
        Some(nonce) => nonce.clone(),
        None => {
            adpi_window::random_nonce().map_err(|message| CliFailure::new(EXIT_WINDOW, message))?
        }
    };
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
    let staging = ProtectedStaging;
    let ports = Ports {
        hasher: &hasher,
        state: &state,
        elevation: &elevation,
        verifier: &verifier,
        cli: &cli,
        probe: &probe,
        status: &status_sampler,
        record: &record,
        staging: &staging,
    };
    let outcome = run_live(spec, &ports, &nonce).map_err(map_live_error)?;
    let evidence_path = outcome.final_path.as_ref().unwrap_or(&outcome.pending_path);
    let summary = serde_json::json!({
        "schema_version": 1,
        "mode": "live",
        "window_id": spec.window_id,
        "nonce": nonce,
        "outcome": outcome.evidence.outcome.as_str(),
        "evidence": sanitize(&evidence_path.display().to_string()),
        "probe_exit_code": outcome.evidence.counters.probe_exit_code,
        "probe_timed_out": outcome.evidence.counters.probe_timed_out,
        "active_processes_at_close": outcome.evidence.counters.active_processes_at_close,
        "failure": outcome.evidence.failure,
    });
    println!("{summary}");
    if outcome.evidence.outcome == adpi_window::Outcome::Pass {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(EXIT_WINDOW))
    }
}

#[cfg(windows)]
fn map_live_error(error: LiveError) -> CliFailure {
    match error {
        LiveError::ElevationRequired | LiveError::Elevation(_) => {
            CliFailure::new(EXIT_ELEVATION, error.to_string())
        }
        LiveError::Preflight(_) => CliFailure::new(EXIT_PREFLIGHT, error.to_string()),
        LiveError::Staging(_) | LiveError::Evidence(_) => {
            CliFailure::new(EXIT_WINDOW, error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{run, EXIT_USAGE};

    /// `--mode live` fails closed at the CLI entry: parse rejects it before
    /// any hashing, staging, elevation check or child process, with the
    /// precise phase-2 message. The debug-only opt-in variable is absent
    /// here, so this is the release behavior too: no install, start,
    /// status, probe, stop or uninstall call can occur.
    #[test]
    fn live_is_rejected_before_any_side_effect() {
        let dir =
            std::env::temp_dir().join(format!("adpi-window-live-reject-{}", std::process::id()));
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
