//! CLI-only control contracts for AdaptiveDPI.

#![forbid(unsafe_code)]

mod commands;
#[cfg(windows)]
mod pipe_transport;

pub use commands::doctor;
pub use commands::update::{run_update, UpdateOptions, UpdateOutcome};
pub use commands::{
    parse, render_help, run_with_output, run_with_transport, Cli, CliCommand, CliError, ExitCode,
    ServiceInstallPlan, ServiceUninstallPlan,
};
#[cfg(windows)]
pub use pipe_transport::PipeTransport;
