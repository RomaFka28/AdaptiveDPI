//! Bounded probe process inside a Windows job object.
//!
//! The runner creates a job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//! spawns the probe suspended, assigns it to the job before its first thread
//! can run, resumes it, and waits for a bounded time. A timeout calls
//! `TerminateJobObject`, then job accounting (`ActiveProcesses`) is polled to
//! zero while the job handle is still open, and only then is the handle closed.
//! The handle cannot be queried after the last close, so the explicit
//! termination is what makes `ActiveProcesses == 0` provable; closing the job
//! remains the final safety net, and a dedicated test drops a job without
//! terminating it to prove kill-on-close. Spawning suspended is what keeps a
//! grandchild created by the probe's first instructions inside the job: without
//! suspension that child escapes assignment and survives the pass. Every
//! failure path kills the job and reaps the child. Job accounting replaces
//! recursive process-tree walking.
//!
//! The job API is called directly; there is no mocked production path. Tests
//! exercise the real calls with harmless children (`cmd /c exit` and a
//! PowerShell sleep).

use std::fmt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenThread, ResumeThread, WaitForSingleObject, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME,
};

use crate::probe::{ProbeReport, ProbeRequest, ProbeRunner};
use crate::spec::{revalidate_use_path, validate_probe_args};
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
    validate_probe_args(&command.args).map_err(JobError::new)?;
    let job = Job::create()?;

    let program =
        revalidate_use_path(&command.program, "the probe binary").map_err(JobError::new)?;
    let mut process_command = Command::new(&program);
    process_command
        .args(&command.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(directory) = &command.current_dir {
        let current =
            revalidate_use_path(directory, "the probe working directory").map_err(JobError::new)?;
        process_command.current_dir(current);
    }
    let label = format!("probe '{}'", display_path(&command.program));
    let mut child = spawn_suspended(&mut process_command, &job, &label)?;
    let process = child.as_raw_handle() as HANDLE;

    let started = Instant::now();
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: the process handle is live until child.wait() below.
    let wait = unsafe { WaitForSingleObject(process, timeout_ms) };
    let timed_out = wait == WAIT_TIMEOUT;
    let mut problems: Option<JobError> = None;
    let mut leftover = 0u32;
    let mut status: Option<std::process::ExitStatus> = None;

    if wait != WAIT_OBJECT_0 && !timed_out {
        problems = Some(JobError::new(format!(
            "WaitForSingleObject returned unexpected code {wait}"
        )));
    } else if timed_out {
        if let Err(error) = job.terminate() {
            problems = Some(error);
        }
    } else {
        // Reap the direct child before accounting for leftovers: the job
        // keeps counting a signaled process until it is reaped, so on a slow
        // runner the finished child itself looks like a leftover.
        match child.wait() {
            Ok(observed) => status = Some(observed),
            Err(error) => {
                problems = Some(JobError::new(format!(
                    "cannot reap probe '{}': {error}",
                    display_path(&command.program)
                )));
            }
        }
        if problems.is_none() {
            // A helper can spawn a short-lived child of its own. Give the job
            // a bounded grace period to drain after the direct child is
            // reaped, so a child that is already exiting is not reported as a
            // leak on a slow runner. A genuinely long-lived leftover stays
            // active for the whole period and is still caught below.
            let mut remaining = match job.accounting() {
                Ok(accounting) => accounting.ActiveProcesses,
                Err(error) => {
                    problems = Some(error);
                    0
                }
            };
            for _ in 0..20 {
                if remaining == 0 || problems.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                match job.accounting() {
                    Ok(next) => remaining = next.ActiveProcesses,
                    Err(error) => {
                        problems = Some(error);
                        break;
                    }
                }
            }
            if remaining > 0 {
                leftover = remaining;
                if let Err(error) = job.terminate() {
                    problems = Some(error);
                }
            }
        }
    }

    if problems.is_none() {
        if let Err(error) = job.wait_until_zero(ZERO_POLL_TIMEOUT) {
            problems = Some(error);
        }
    }

    let accounting = job.accounting().ok();
    job.close();

    if let Some(error) = problems {
        return Err(error);
    }
    let status = match status {
        Some(status) => status,
        None => child.wait().map_err(|error| {
            JobError::new(format!(
                "cannot reap probe '{}': {error}",
                display_path(&command.program)
            ))
        })?,
    };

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
        let mut command = ProbeCommand::new(request.program.clone());
        command.args = request.args.clone();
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

/// Spawns a suspended child, assigns it to the job before its first thread
/// can run, then resumes it.
///
/// Suspension closes the race where a grandchild created between spawn and
/// assignment escapes the job and survives the run. On every failure path the
/// job is terminated and the child is killed and reaped before the error is
/// returned.
///
/// # Errors
///
/// Returns [JobError] when the spawn, thread lookup, assignment or resume
/// fails.
pub(crate) fn spawn_suspended(
    command: &mut Command,
    job: &Job,
    label: &str,
) -> Result<Child, JobError> {
    command.creation_flags(CREATE_SUSPENDED);
    let mut child = command
        .spawn()
        .map_err(|error| JobError::new(format!("cannot start {label}: {error}")))?;
    let failed = |child: &mut Child, message: JobError| {
        let _ = job.terminate();
        let _ = child.kill();
        let _ = child.wait();
        message
    };
    let thread = match open_primary_thread(child.id()) {
        Ok(thread) => thread,
        Err(error) => return Err(failed(&mut child, error)),
    };
    let thread = HandleGuard(thread);
    let process = child.as_raw_handle() as HANDLE;
    // SAFETY: the job and process handles are live for the call; the job
    // owns the process after a successful assignment.
    if unsafe { AssignProcessToJobObject(job.0, process) } == 0 {
        return Err(failed(&mut child, JobError::os("AssignProcessToJobObject")));
    }
    // SAFETY: the thread handle was opened for suspend/resume on a suspended
    // child of this process and is closed by the guard below.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        return Err(failed(&mut child, JobError::os("ResumeThread")));
    }
    Ok(child)
}

/// Opens the single thread of a suspended child for resume.
///
/// The child was spawned suspended, so exactly one thread exists and it
/// cannot exit on its own; the lookup cannot mistake a reused thread id.
///
/// # Errors
///
/// Returns [JobError] when the snapshot cannot be taken or the thread cannot
/// be opened.
fn open_primary_thread(pid: u32) -> Result<HANDLE, JobError> {
    // SAFETY: a null handle is checked against INVALID_HANDLE_VALUE and
    // closed by the guard.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(JobError::os("CreateToolhelp32Snapshot"));
    }
    let snapshot = HandleGuard(snapshot);
    // SAFETY: dwSize is initialised for this exact structure and the snapshot
    // handle is live; the entry is stack-owned.
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<THREADENTRY32>()).unwrap_or(0);
    let mut more = unsafe { Thread32First(snapshot.0, &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: the thread id was observed live in this snapshot and
            // belongs to our suspended child.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(JobError::os("OpenThread"));
            }
            return Ok(thread);
        }
        // SAFETY: same live snapshot and stack-owned entry as above.
        more = unsafe { Thread32Next(snapshot.0, &mut entry) };
    }
    Err(JobError::new(format!(
        "the suspended probe (pid {pid}) has no visible thread"
    )))
}

/// Closes a Win32 handle exactly once.
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: the handle is owned by this guard and closes once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub(crate) struct Job(HANDLE);

impl Job {
    pub(crate) fn create() -> Result<Self, JobError> {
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

    pub(crate) fn accounting(&self) -> Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobError> {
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

    pub(crate) fn terminate(&self) -> Result<(), JobError> {
        // SAFETY: the job handle is live.
        if unsafe { TerminateJobObject(self.0, 1) } == 0 {
            return Err(JobError::os("TerminateJobObject"));
        }
        Ok(())
    }

    pub(crate) fn wait_until_zero(&self, timeout: Duration) -> Result<(), JobError> {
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

    pub(crate) fn close(mut self) {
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
    use crate::job::JobProbeRunner;
    use crate::probe::{ProbeRequest, ProbeRunner};

    fn system_root() -> PathBuf {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned()))
    }

    fn cmd() -> PathBuf {
        system_root().join("System32/cmd.exe")
    }

    fn powershell() -> PathBuf {
        system_root().join("System32/WindowsPowerShell/v1.0/powershell.exe")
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
    fn runner_passes_validated_probe_arguments() {
        let request = ProbeRequest {
            program: cmd(),
            args: vec!["/c".to_owned(), "exit".to_owned(), "5".to_owned()],
            timeout: Duration::from_secs(15),
        };
        let report = JobProbeRunner
            .run(&request)
            .expect("probe runner must pass the arguments");
        assert_eq!(report.exit_code, Some(5));
        assert_eq!(report.active_processes_at_close, 0);
    }

    #[test]
    fn invalid_probe_arguments_are_rejected_before_spawn() {
        let mut command = ProbeCommand::new(cmd());
        command.args = vec!["/c".to_owned(), "bad\nargument".to_owned()];
        let error = run_probe(&command, Duration::from_millis(500)).expect_err("invalid");
        assert!(
            error.message().contains("printable ASCII"),
            "unexpected: {}",
            error.message()
        );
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
        let missing = std::env::temp_dir().join(format!(
            "adpi-window-not-executable-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&missing, b"not a program").expect("fixture");
        let mut command = ProbeCommand::new(missing.clone());
        command.args = vec!["/c".to_owned()];
        let error = run_probe(&command, Duration::from_millis(500)).expect_err("missing");
        assert!(
            error.message().contains("cannot start probe"),
            "unexpected: {}",
            error.message()
        );
        let _ = std::fs::remove_file(&missing);
    }

    #[test]
    fn relative_program_is_rejected_before_spawn() {
        let mut command = ProbeCommand::new(PathBuf::from("probe.exe"));
        command.args = vec!["/c".to_owned()];
        let error = run_probe(&command, Duration::from_millis(500)).expect_err("relative");
        assert!(
            error.message().contains("must be an absolute path"),
            "unexpected: {}",
            error.message()
        );
    }

    #[test]
    fn grandchild_spawned_first_is_still_contained() {
        let mut command = ProbeCommand::new(powershell());
        command.args = vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            "Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -WindowStyle Hidden; Start-Sleep -Seconds 3".to_owned(),
        ];
        let outcome = run_probe(&command, Duration::from_secs(60)).expect("probe");
        assert!(!outcome.timed_out, "the probe exits on its own");
        assert!(outcome.killed, "the leftover grandchild must be terminated");
        assert_eq!(
            outcome.active_processes_at_close, 0,
            "job accounting must report no survivor"
        );
        assert!(
            outcome.total_processes >= 2,
            "child and grandchild must both be counted"
        );
    }
}
