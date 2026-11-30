//! Bounded probe process inside a Windows job object.
//!
//! The runner creates a job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//! assigns the spawned probe and waits for a bounded time. A timeout calls
//! `TerminateJobObject`, then job accounting (`ActiveProcesses`) is polled to
//! zero while the job handle is still open, and only then is the handle closed.
//! The handle cannot be queried after the last close, so the explicit
//! termination is what makes `ActiveProcesses == 0` provable; closing the job
//! remains the final safety net, and a dedicated test drops a job without
//! terminating it to prove kill-on-close. Job accounting replaces recursive
//! process-tree walking.
//!
//! The job API is called directly; there is no mocked production path. Tests
//! exercise the real calls with harmless children (`cmd /c exit` and a
//! PowerShell sleep).

use std::fmt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::text::{display_path, sanitize};

/// How long the runner waits for job accounting to reach zero after terminate.
const ZERO_POLL_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll interval for job accounting.
const ZERO_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// One probe command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeCommand {
    /// Executable path.
    pub program: PathBuf,
    /// Arguments.
    pub args: Vec<String>,
    /// Optional working directory.
    pub current_dir: Option<PathBuf>,
}

impl ProbeCommand {
    /// Creates a command with the given executable and no arguments.
    #[must_use]
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            args: Vec::new(),
            current_dir: None,
        }
    }
}

/// Job runner failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobError(String);

impl JobError {
    fn os(operation: &str) -> Self {
        Self(sanitize(&format!(
            "{operation} failed: {}",
            std::io::Error::last_os_error()
        )))
    }

    fn new(message: impl Into<String>) -> Self {
        Self(sanitize(&message.into()))
    }

    /// ASCII message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JobError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for JobError {}

/// Result of one bounded probe run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// Exit code of the direct child.
    pub exit_code: Option<i32>,
    /// The bounded wait expired.
    pub timed_out: bool,
    /// The job was terminated by this runner.
    pub killed: bool,
    /// Active job processes terminated after the direct child exited.
    pub leftover_processes_terminated: u32,
    /// Job accounting active processes immediately before close.
    pub active_processes_at_close: u32,
    /// Job accounting total processes observed at close.
    pub total_processes: u32,
    /// Wall time of the bounded wait.
    pub wall_ms: u64,
}

/// Runs one probe under a kill-on-close job object.
///
/// # Errors
///
/// Returns [JobError] when the job cannot be created or configured, the child
/// cannot be spawned or assigned, the wait or accounting fails, or accounting
/// does not reach zero after termination.
pub fn run_probe(command: &ProbeCommand, timeout: Duration) -> Result<ProbeOutcome, JobError> {
    let job = Job::create()?;

    let mut process_command = Command::new(&command.program);
    process_command
        .args(&command.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(directory) = &command.current_dir {
        process_command.current_dir(directory);
    }
    let mut child = process_command.spawn().map_err(|error| {
        JobError::new(format!(
            "cannot start probe '{}': {error}",
            display_path(&command.program)
        ))
    })?;

    let process = child.as_raw_handle() as HANDLE;
    // SAFETY: both handles are live for the call; the job owns the process
    // after a successful assignment.
    if unsafe { AssignProcessToJobObject(job.0, process) } == 0 {
        let error = JobError::os("AssignProcessToJobObject");
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let started = Instant::now();
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: the process handle is live until child.wait() below.
    let wait = unsafe { WaitForSingleObject(process, timeout_ms) };
    let timed_out = wait == WAIT_TIMEOUT;
    let mut problems: Option<JobError> = None;
    let mut leftover = 0u32;

    if wait != WAIT_OBJECT_0 && !timed_out {
        problems = Some(JobError::new(format!(
            "WaitForSingleObject returned unexpected code {wait}"
        )));
    } else if timed_out {
        if let Err(error) = job.terminate() {
            problems = Some(error);
        }
    } else {
        match job.accounting() {
            Ok(accounting) if accounting.ActiveProcesses > 0 => {
                leftover = accounting.ActiveProcesses;
                if let Err(error) = job.terminate() {
                    problems = Some(error);
                }
            }
            Ok(_) => {}
            Err(error) => problems = Some(error),
        }
    }

    if problems.is_none() {
        if let Err(error) = job.wait_until_zero(ZERO_POLL_TIMEOUT) {
            problems = Some(error);
        }
    }

    let accounting = job.accounting().ok();
    job.close();

    let status = child.wait();
    if let Some(error) = problems {
        return Err(error);
    }
    let status = status.map_err(|error| {
        JobError::new(format!(
            "cannot reap probe '{}': {error}",
            display_path(&command.program)
        ))
    })?;

    Ok(ProbeOutcome {
        exit_code: status.code(),
        timed_out,
        killed: timed_out || leftover > 0,
        leftover_processes_terminated: leftover,
        active_processes_at_close: accounting
            .as_ref()
            .map_or(u32::MAX, |info| info.ActiveProcesses),
        total_processes: accounting.as_ref().map_or(0, |info| info.TotalProcesses),
        wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Production probe runner.
#[derive(Clone, Copy, Debug, Default)]
pub struct JobProbeRunner;

impl ProbeRunner for JobProbeRunner {
    fn run(&self, request: &ProbeRequest) -> Result<ProbeReport, String> {
        let command = ProbeCommand::new(request.program.clone());
        run_probe(&command, request.timeout)
            .map(|outcome| ProbeReport {
                exit_code: outcome.exit_code,
                timed_out: outcome.timed_out,
                killed: outcome.killed,
                leftover_processes_terminated: outcome.leftover_processes_terminated,
                active_processes_at_close: outcome.active_processes_at_close,
                total_processes: outcome.total_processes,
                wall_ms: outcome.wall_ms,
            })
            .map_err(|error| error.message().to_owned())
    }
}

struct Job(HANDLE);

impl Job {
    fn create() -> Result<Self, JobError> {
        // SAFETY: a null name creates an anonymous job; the handle is checked.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(JobError::os("CreateJobObjectW"));
        }
        let job = Self(handle);
        // SAFETY: the structure is zero-initialised for this API and lives
        // through the call.
        let mut information: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size =
            u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0);
        // SAFETY: the job handle is live and the pointer/length describe the
        // initialised structure.
        let set = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &information as *const _ as *const std::ffi::c_void,
                size,
            )
        };
        if set == 0 {
            return Err(JobError::os("SetInformationJobObject"));
        }
        Ok(job)
    }

    fn accounting(&self) -> Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobError> {
        // SAFETY: the structure is zero-initialised and the API writes at most
        // its own size.
        let mut information: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>())
            .unwrap_or(0);
        // SAFETY: the job handle is live and the output pointer is valid.
        let query = unsafe {
            QueryInformationJobObject(
                self.0,
                JobObjectBasicAccountingInformation,
                &mut information as *mut _ as *mut std::ffi::c_void,
                size,
                null_mut(),
            )
        };
        if query == 0 {
            return Err(JobError::os("QueryInformationJobObject"));
        }
        Ok(information)
    }

    fn terminate(&self) -> Result<(), JobError> {
        // SAFETY: the job handle is live.
        if unsafe { TerminateJobObject(self.0, 1) } == 0 {
            return Err(JobError::os("TerminateJobObject"));
        }
        Ok(())
    }

    fn wait_until_zero(&self, timeout: Duration) -> Result<(), JobError> {
        let started = Instant::now();
        loop {
            let active = self.accounting()?.ActiveProcesses;
            if active == 0 {
                return Ok(());
            }
            if started.elapsed() >= timeout {
                return Err(JobError::new(format!(
                    "job accounting still reports {active} active process(es) after {timeout:?}"
                )));
            }
            std::thread::sleep(ZERO_POLL_INTERVAL);
        }
    }

    fn close(mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle was created by CreateJobObjectW and is closed
            // once; Drop sees the null handle afterwards.
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the job handle is owned by this value and closes once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{run_probe, ProbeCommand};

    fn cmd() -> PathBuf {
        PathBuf::from("cmd.exe")
    }

    fn powershell() -> PathBuf {
        PathBuf::from("powershell.exe")
    }

    #[test]
    fn short_child_completes_with_its_exit_code() {
        let mut command = ProbeCommand::new(cmd());
        command.args = vec!["/c".to_owned(), "exit".to_owned(), "7".to_owned()];
        let outcome = run_probe(&command, Duration::from_secs(15)).expect("probe");
        assert_eq!(outcome.exit_code, Some(7));
        assert!(!outcome.timed_out);
        assert!(!outcome.killed);
        assert_eq!(outcome.active_processes_at_close, 0);
        assert!(outcome.total_processes >= 1);
    }

    #[test]
    fn long_child_is_killed_at_the_bound_and_job_is_empty() {
        let mut command = ProbeCommand::new(powershell());
        command.args = vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            "Start-Sleep -Seconds 30".to_owned(),
        ];
        let outcome = run_probe(&command, Duration::from_millis(1000)).expect("probe");
        assert!(outcome.timed_out, "the wait must expire");
        assert!(outcome.killed, "the job must be terminated");
        assert_eq!(
            outcome.active_processes_at_close, 0,
            "job accounting must report no survivor"
        );
        assert!(outcome.wall_ms < 15_000);
    }

    #[test]
    fn closing_the_job_kills_a_long_child() {
        use std::os::windows::io::AsRawHandle;
        use std::process::{Command, Stdio};

        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let job = super::Job::create().expect("job");
        let mut child = Command::new(powershell())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("child");
        let process = child.as_raw_handle() as HANDLE;
        // SAFETY: both handles are live for the call.
        assert_ne!(unsafe { AssignProcessToJobObject(job.0, process) }, 0);
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            child.try_wait().expect("poll").is_none(),
            "the child must still be running before the job closes"
        );
        job.close();
        // SAFETY: the process handle stays valid until child.wait().
        let wait = unsafe { WaitForSingleObject(process, 10_000) };
        assert_eq!(
            wait,
            windows_sys::Win32::Foundation::WAIT_OBJECT_0,
            "closing the job must kill the child"
        );
        let _ = child.wait().expect("reap");
    }

    #[test]
    fn missing_program_is_an_error_without_a_process() {
        let command = ProbeCommand::new(PathBuf::from("adpi-window-missing-probe.exe"));
        let error = run_probe(&command, Duration::from_millis(500)).expect_err("missing");
        assert!(error.message().contains("cannot start probe"));
    }
}
