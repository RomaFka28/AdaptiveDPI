//! CLI invocation seam.
//!
//! The live window never runs Cargo and never builds anything. It invokes the
//! prebuilt adpi-cli binary with exactly one subcommand and --json. Every
//! invocation runs inside a kill-on-close job object (from a suspended spawn,
//! like the probe), so a timed-out PowerShell verifier cannot leave children
//! alive; stdout and stderr are captured for the install report. On install
//! the verified WinDivert package and verifier script travel as environment
//! variables. Tests replace this seam with a recorder, and the supervision
//! loop is covered directly with harmless children.

use std::fmt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::io::Read;
#[cfg(windows)]
use std::process::Child;
#[cfg(windows)]
use std::thread;

#[cfg(windows)]
use crate::job::{spawn_suspended, Job};
#[cfg(windows)]
use crate::spec::revalidate_use_path;
#[cfg(windows)]
use crate::text::{display_path, sanitize};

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
    /// Query the running service over status JSON; read-only, never mutates.
    Status,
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
            Self::Status => "status",
        }
    }
}

impl fmt::Display for CliStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One machine-readable `adpi-cli` error document from stderr.
///
/// The real CLI prints exactly one compact JSON document to stderr with
/// `--json` (`{"status":"error","code":"...","message":"..."}`) and exits 1;
/// usage errors exit 2. The window never parses error text: it reads the
/// stable `code` field, so a changed message cannot change the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliErrorDocument {
    /// Always `error`.
    pub status: String,
    /// Stable machine-readable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

/// Parses one CLI stderr error document.
///
/// Returns `None` for plain text, a status document or a malformed document,
/// so a caller never mistakes a success document for an error code. Any
/// surrounding whitespace and a trailing newline are accepted because the
/// CLI terminates every stream with one newline.
#[must_use]
pub fn parse_cli_error_document(text: &str) -> Option<CliErrorDocument> {
    let value: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    if value.get("status").and_then(serde_json::Value::as_str) != Some("error") {
        return None;
    }
    let field = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    Some(CliErrorDocument {
        status: "error".to_owned(),
        code: field("code")?,
        message: field("message")?,
    })
}

/// Environment variable carrying the verified WinDivert package to install.
pub const WINDIVERT_PACKAGE_ENV: &str = "ADPI_WINDIVERT_PACKAGE";

/// Environment variable carrying the validated verifier script to install.
pub const WINDIVERT_VERIFIER_ENV: &str = "ADPI_WINDIVERT_VERIFIER";

/// Successful observation of one CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutcome {
    /// Process exit code.
    pub exit_code: i32,
    /// Wall time of the invocation.
    pub wall_ms: u64,
    /// Captured stdout (lossy UTF-8, capped).
    pub stdout: String,
    /// Captured stderr (lossy UTF-8, capped).
    pub stderr: String,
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
    /// Process exit code when the CLI produced one.
    pub exit_code: Option<i32>,
    /// Wall time of the failed invocation.
    pub wall_ms: u64,
    /// Capped, sanitized stdout from the failed invocation.
    pub stdout: String,
    /// Capped, sanitized stderr from the failed invocation.
    pub stderr: String,
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} failed: {}", self.step, self.message)
    }
}

impl std::error::Error for CliError {}

/// Narrow seam over the prebuilt CLI.
pub trait CliRunner {
    /// Runs one operation with a bounded wait.
    ///
    /// The caller passes the timeout for this invocation: status polling
    /// caps it by the remaining poll deadline so one slow attempt can never
    /// outlive the whole poll.
    ///
    /// # Errors
    ///
    /// Returns [CliError] when the process cannot be started, exits non-zero,
    /// or exceeds its timeout.
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError>;
}

/// Production runner for the prebuilt adpi-cli binary.
#[derive(Clone, Debug)]
pub struct ProcessCliRunner {
    cli: PathBuf,
    package_dir: PathBuf,
    windivert_zip: PathBuf,
    windivert_verifier: PathBuf,
}

impl ProcessCliRunner {
    /// Creates a runner bound to one CLI package.
    ///
    /// `package_dir` must be the directory that contains the prebuilt
    /// adpi-cli and the candidate service package; the CLI install command
    /// resolves its source files from its own executable directory.
    /// `windivert_verifier` is the validated verifier script handed to the
    /// CLI on install.
    #[must_use]
    pub fn new(
        cli: PathBuf,
        package_dir: PathBuf,
        windivert_zip: PathBuf,
        windivert_verifier: PathBuf,
    ) -> Self {
        Self {
            cli,
            package_dir,
            windivert_zip,
            windivert_verifier,
        }
    }
}

/// How long supervision waits for job accounting to reach zero after a
/// timeout termination before closing the job.
#[cfg(windows)]
const CLI_ZERO_POLL_TIMEOUT: Duration = Duration::from_secs(5);

/// Cap for one captured CLI stream; the JSON reports are small.
#[cfg(windows)]
const CLI_CAPTURE_CAP_BYTES: usize = 1024 * 1024;

impl CliRunner for ProcessCliRunner {
    #[cfg(windows)]
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
        let cli = revalidate_use_path(&self.cli, "the CLI binary").map_err(|message| CliError {
            step,
            message,
            timed_out: false,
            exit_code: None,
            wall_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
        })?;
        let package_dir = revalidate_use_path(&self.package_dir, "the CLI package directory")
            .map_err(|message| CliError {
                step,
                message,
                timed_out: false,
                exit_code: None,
                wall_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
            })?;
        let mut command = Command::new(&cli);
        command
            .arg(step.as_str())
            .arg("--json")
            .current_dir(&package_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if step == CliStep::Install {
            let zip = revalidate_use_path(&self.windivert_zip, "the WinDivert ZIP").map_err(
                |message| CliError {
                    step,
                    message,
                    timed_out: false,
                    exit_code: None,
                    wall_ms: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            )?;
            let verifier =
                revalidate_use_path(&self.windivert_verifier, "the WinDivert verifier script")
                    .map_err(|message| CliError {
                        step,
                        message,
                        timed_out: false,
                        exit_code: None,
                        wall_ms: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })?;
            command.env(WINDIVERT_PACKAGE_ENV, &zip);
            command.env(WINDIVERT_VERIFIER_ENV, &verifier);
        }
        let job = Job::create().map_err(|error| CliError {
            step,
            message: error.message().to_owned(),
            timed_out: false,
            exit_code: None,
            wall_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
        })?;
        let label = format!("CLI '{}'", display_path(&self.cli));
        let child = spawn_suspended(&mut command, &job, &label).map_err(|error| CliError {
            step,
            message: error.message().to_owned(),
            timed_out: false,
            exit_code: None,
            wall_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
        })?;
        supervise_child(step, child, job, timeout)
    }

    #[cfg(not(windows))]
    fn run(&self, step: CliStep, timeout: Duration) -> Result<CliOutcome, CliError> {
        let _ = &self.windivert_verifier;
        let mut command = Command::new(&self.cli);
        command
            .arg(step.as_str())
            .arg("--json")
            .current_dir(&self.package_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if step == CliStep::Install {
            command.env(WINDIVERT_PACKAGE_ENV, &self.windivert_zip);
        }
        let started = Instant::now();
        let mut child = command.spawn().map_err(|error| CliError {
            step,
            message: format!("cannot start the CLI: {error}"),
            timed_out: false,
            exit_code: None,
            wall_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
        })?;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let wall_ms = elapsed_ms(started);
                    return match status.code() {
                        Some(0) => Ok(CliOutcome {
                            exit_code: 0,
                            wall_ms,
                            stdout: String::new(),
                            stderr: String::new(),
                        }),
                        Some(code) => Err(CliError {
                            step,
                            message: format!("exit code {code}"),
                            timed_out: false,
                            exit_code: None,
                            wall_ms: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        }),
                        None => Err(CliError {
                            step,
                            message: "ended without an exit code".to_owned(),
                            timed_out: false,
                            exit_code: None,
                            wall_ms: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        }),
                    };
                }
                Ok(None) => {
                    if started.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(CliError {
                            step,
                            message: format!("timed out after {} ms", elapsed_ms(started)),
                            timed_out: true,
                            exit_code: None,
                            wall_ms: 0,
                            stdout: String::new(),
                            stderr: String::new(),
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
                        exit_code: None,
                        wall_ms: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
            }
        }
    }
}

/// Supervises one job-contained child until it exits or the timeout expires.
///
/// Reader threads drain both pipes from the spawn so a verbose child can
/// never block on a full pipe; on timeout the job is terminated, accounting
/// is polled to zero, and the readers join because every pipe holder is dead.
/// Leftover job processes after a clean child exit are terminated the same
/// way. The job handle closes on every path, which remains the final safety
/// net.
///
/// # Errors
///
/// Returns [CliError] for a non-zero exit, a wait failure, a timeout, or
/// job accounting that does not reach zero.
#[cfg(windows)]
pub(crate) fn supervise_child(
    step: CliStep,
    mut child: Child,
    job: Job,
    timeout: Duration,
) -> Result<CliOutcome, CliError> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = thread::spawn(move || drain_capped(stdout_pipe));
    let stderr_thread = thread::spawn(move || drain_capped(stderr_pipe));
    let started = Instant::now();
    let mut timed_out = false;
    let mut problem: Option<String> = None;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                problem = Some(format!("wait failed: {error}"));
                break;
            }
        }
    }
    if timed_out || problem.is_none() {
        let accounting = job.accounting();
        let active = accounting
            .as_ref()
            .map(|info| info.ActiveProcesses)
            .unwrap_or(u32::MAX);
        if timed_out || active > 0 {
            if let Err(error) = job.terminate() {
                problem = Some(error.message().to_owned());
            }
        }
        if problem.is_none() {
            if let Err(error) = job.wait_until_zero(CLI_ZERO_POLL_TIMEOUT) {
                problem = Some(error.message().to_owned());
            }
        }
    }
    job.close();
    let _ = child.kill();
    let status = child.wait();
    let stdout = sanitize(&stdout_thread.join().unwrap_or_default());
    let stderr = sanitize(&stderr_thread.join().unwrap_or_default());
    let wall_ms = elapsed_ms(started);
    let fail = |message: String, timed_out: bool, exit_code: Option<i32>| CliError {
        step,
        message,
        timed_out,
        exit_code,
        wall_ms,
        stdout: stdout.clone(),
        stderr: stderr.clone(),
    };
    if timed_out && problem.is_none() {
        return Err(fail(
            format!("timed out after {wall_ms} ms; the job was terminated"),
            true,
            None,
        ));
    }
    if let Some(message) = problem {
        return Err(fail(message, timed_out, None));
    }
    let status =
        status.map_err(|error| fail(format!("cannot reap the CLI: {error}"), false, None))?;
    match status.code() {
        Some(0) => Ok(CliOutcome {
            exit_code: 0,
            wall_ms,
            stdout,
            stderr,
        }),
        Some(code) => Err(fail(format!("exit code {code}"), false, Some(code))),
        None => Err(fail("ended without an exit code".to_owned(), false, None)),
    }
}

/// Reads one pipe to a capped lossy string.
///
/// The reader keeps draining after the cap is reached and discards the
/// rest: stopping early would leave pipe data behind, and a child that
/// still writes could then block on a full pipe while the supervisor waits
/// for its exit.
#[cfg(windows)]
fn drain_capped(pipe: Option<impl Read + Send + 'static>) -> String {
    let Some(mut pipe) = pipe else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let room = CLI_CAPTURE_CAP_BYTES.saturating_sub(bytes.len());
                if room > 0 {
                    bytes.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod document_tests {
    use super::parse_cli_error_document;

    #[test]
    fn the_real_error_document_shape_is_parsed() {
        let document = parse_cli_error_document(
            "{\"status\":\"error\",\"code\":\"transport_closed\",\"message\":\"IPC transport is closed\"}\n",
        )
        .expect("real error shape");
        assert_eq!(document.status, "error");
        assert_eq!(document.code, "transport_closed");
        assert!(document.message.contains("transport is closed"));
    }

    #[test]
    fn non_error_documents_and_plain_text_are_not_error_codes() {
        for text in [
            "IPC transport is closed: the AdaptiveDPI service is not reachable",
            "{\"status\":\"ok\",\"state\":\"running\"}",
            "{\"status\":\"installed\",\"install_root\":\"C:/x\"}",
            "{\"status\":\"error\",\"message\":\"no code\"}",
            "{\"status\":\"error\",\"code\":\"x\"}",
            "not json",
        ] {
            assert!(
                parse_cli_error_document(text).is_none(),
                "unexpected error document for {text:?}"
            );
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use super::{spawn_suspended, supervise_child, Job};
    use crate::cli::CliStep;

    fn powershell() -> PathBuf {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe")
    }

    fn sleeper_with_grandchild() -> Command {
        let mut command = Command::new(powershell());
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -WindowStyle Hidden; Start-Sleep -Seconds 30",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    #[test]
    fn timeout_terminates_the_job_and_leaves_no_process() {
        let job = Job::create().expect("job");
        let mut command = sleeper_with_grandchild();
        let child = spawn_suspended(&mut command, &job, "test sleeper").expect("spawn");
        let started = std::time::Instant::now();
        let error = supervise_child(CliStep::Start, child, job, Duration::from_secs(3))
            .expect_err("timeout");
        assert!(error.timed_out, "the bounded wait must expire");
        assert!(error.message.contains("terminated"));
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "termination must be prompt"
        );
    }

    #[test]
    fn nonzero_exit_carries_sanitized_output_and_code() {
        let job = Job::create().expect("job");
        let mut command = Command::new("cmd.exe");
        command
            .args(["/c", "echo bad-output & exit 3"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_suspended(&mut command, &job, "test failure").expect("spawn");
        let error = supervise_child(CliStep::Install, child, job, Duration::from_secs(30))
            .expect_err("non-zero exit");
        assert_eq!(error.exit_code, Some(3));
        assert!(error.message.contains("exit code 3"));
        assert!(
            error.stdout.contains("bad-output"),
            "failure must carry stdout, got {:?}",
            error.stdout
        );
        assert!(error.stdout.is_ascii());
        assert!(error.wall_ms <= 30_000);
    }

    #[test]
    fn status_step_spells_the_read_only_command() {
        assert_eq!(CliStep::Status.as_str(), "status");
        assert_eq!(format!("{}", CliStep::Status), "status");
    }

    #[test]
    fn fast_child_stdout_is_captured() {
        let job = Job::create().expect("job");
        let mut command = Command::new("cmd.exe");
        command
            .args(["/c", "echo", "installed-ok"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_suspended(&mut command, &job, "test echo").expect("spawn");
        let outcome = supervise_child(CliStep::Install, child, job, Duration::from_secs(30))
            .expect("capture");
        assert_eq!(outcome.exit_code, 0);
        assert!(
            outcome.stdout.contains("installed-ok"),
            "stdout must be captured, got {:?}",
            outcome.stdout
        );
    }

    #[test]
    fn drain_capped_stops_at_the_cap_but_drains_the_pipe() {
        use std::io::Read;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        struct Drainer {
            remaining: usize,
            total: Arc<AtomicUsize>,
        }
        impl Read for Drainer {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let take = buffer.len().min(self.remaining);
                buffer[..take].fill(b'x');
                self.remaining -= take;
                self.total.fetch_add(take, Ordering::Relaxed);
                Ok(take)
            }
        }
        let total = Arc::new(AtomicUsize::new(0));
        let produced = super::CLI_CAPTURE_CAP_BYTES + 16_384;
        let text = super::drain_capped(Some(Drainer {
            remaining: produced,
            total: total.clone(),
        }));
        assert_eq!(text.len(), super::CLI_CAPTURE_CAP_BYTES);
        assert!(text.bytes().all(|byte| byte == b'x'));
        assert_eq!(
            total.load(Ordering::Relaxed),
            produced,
            "the pipe must be drained past the cap"
        );
    }

    #[test]
    fn grandchild_leftovers_are_terminated_on_clean_exit() {
        let job = Job::create().expect("job");
        let mut command = Command::new(powershell());
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -WindowStyle Hidden",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_suspended(&mut command, &job, "test parent").expect("spawn");
        let outcome =
            supervise_child(CliStep::Stop, child, job, Duration::from_secs(30)).expect("exit");
        assert_eq!(outcome.exit_code, 0);
    }
}
