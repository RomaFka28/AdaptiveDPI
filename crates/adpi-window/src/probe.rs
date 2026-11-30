//! Probe request/report types and the runner port.

use std::path::PathBuf;
use std::time::Duration;

/// One probe process to run inside a job object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    /// Absolute path to the prebuilt probe binary.
    pub program: PathBuf,
    /// Validated arguments handed to the probe.
    pub args: Vec<String>,
    /// Bounded wait for the probe.
    pub timeout: Duration,
}

/// What the job runner observed.
///
/// `timed_out` and `killed` are distinct: a timeout happened first and the
/// kill is the cleanup action that followed. `active_processes_at_close` is
/// the job-accounting count immediately before the job handle was closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeReport {
    /// Process exit code, when the direct child produced one.
    pub exit_code: Option<i32>,
    /// The wait hit its bound.
    pub timed_out: bool,
    /// The job was terminated by this runner.
    pub killed: bool,
    /// Processes still active in the job after the direct child exited and
    /// before the job was terminated, or 0.
    pub leftover_processes_terminated: u32,
    /// Job accounting `ActiveProcesses` immediately before close.
    pub active_processes_at_close: u32,
    /// Job accounting `TotalProcesses` observed at close.
    pub total_processes: u32,
    /// Wall time of the bounded wait.
    pub wall_ms: u64,
}

/// Runs one probe under process cleanup.
pub trait ProbeRunner {
    /// Runs the probe and returns the observed report.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the process, job or accounting operation
    /// fails before a report can be produced.
    fn run(&self, request: &ProbeRequest) -> Result<ProbeReport, String>;
}
