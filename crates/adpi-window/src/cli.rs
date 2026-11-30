//! CLI invocation seam.
//!
//! The live window never runs Cargo and never builds anything. It invokes the
//! prebuilt `adpi-cli` binary with exactly one subcommand and `--json`.
//! Tests replace this seam with a recorder.

use std::fmt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// One service CLI operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliStep {
    /// Install the recorded AdaptiveDPI service and the opt-in WinDivert ZIP.
    Install,
    /// Start the installed service.
    Start,
    /// Stop the installed service.
    Stop,
    /// Remove only the recorded AdaptiveDPI installation.
    Uninstall,
}

impl CliStep {
    /// Subcommand text passed to `adpi-cli`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Uninstall => "uninstall",
        }
    }
}

impl fmt::Display for CliStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Successful observation of one CLI invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliOutcome {
    /// Process exit code.
    pub exit_code: i32,
    /// Wall time of the invocation.
    pub wall_ms: u64,
}

/// CLI invocation failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliError {
    /// Operation that failed.
    pub step: CliStep,
    /// ASCII explanation.
    pub message: String,
    /// The bounded wait expired and the child was killed.
    pub timed_out: bool,
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} failed: {}", self.step, self.message)
    }
}

impl std::error::Error for CliError {}

/// Narrow seam over the prebuilt CLI.
pub trait CliRunner {
    /// Runs one operation.
    ///
    /// # Errors
    ///
    /// Returns [CliError] when the process cannot be started, exits non-zero,
    /// or exceeds its timeout.
    fn run(&self, step: CliStep) -> Result<CliOutcome, CliError>;
}

/// Production runner for the prebuilt `adpi-cli` binary.
#[derive(Clone, Debug)]
pub struct ProcessCliRunner {
    cli: PathBuf,
    package_dir: PathBuf,
    windivert_zip: PathBuf,
    timeout: Duration,
}

impl ProcessCliRunner {
    /// Creates a runner bound to one CLI package.
    ///
    /// `package_dir` must be the directory that contains the prebuilt
    /// `adpi-cli` and the candidate service package; the CLI install command
    /// resolves its source files from its own executable directory.
    #[must_use]
    pub fn new(
        cli: PathBuf,
        package_dir: PathBuf,
        windivert_zip: PathBuf,
        timeout: Duration,
    ) -> Self {
        Self {
            cli,
            package_dir,
            windivert_zip,
            timeout,
        }
    }
}

impl CliRunner for ProcessCliRunner {
    fn run(&self, step: CliStep) -> Result<CliOutcome, CliError> {
        let mut command = Command::new(&self.cli);
        command
            .arg(step.as_str())
            .arg("--json")
            .current_dir(&self.package_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if step == CliStep::Install {
            command.env("ADPI_WINDIVERT_PACKAGE", &self.windivert_zip);
        }
        let started = Instant::now();
        let mut child = command.spawn().map_err(|error| CliError {
            step,
            message: format!("cannot start the CLI: {error}"),
            timed_out: false,
        })?;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let wall_ms = elapsed_ms(started);
                    return match status.code() {
                        Some(0) => Ok(CliOutcome {
                            exit_code: 0,
                            wall_ms,
                        }),
                        Some(code) => Err(CliError {
                            step,
                            message: format!("exit code {code}"),
                            timed_out: false,
                        }),
                        None => Err(CliError {
                            step,
                            message: "ended without an exit code".to_owned(),
                            timed_out: false,
                        }),
                    };
                }
                Ok(None) => {
                    if started.elapsed() >= self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(CliError {
                            step,
                            message: format!("timed out after {} ms", elapsed_ms(started)),
                            timed_out: true,
                        });
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CliError {
                        step,
                        message: format!("wait failed: {error}"),
                        timed_out: false,
                    });
                }
            }
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
