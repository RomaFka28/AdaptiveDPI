//! CLI-only control contracts for AdaptiveDPI.

#![forbid(unsafe_code)]

mod commands;

pub use commands::doctor;
pub use commands::{
    parse, render_help, run_with_output, run_with_transport, Cli, CliCommand, CliError, ExitCode,
    ServiceInstallPlan, ServiceUninstallPlan,
};
