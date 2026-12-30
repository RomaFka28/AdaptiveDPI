//! CLI-only control contracts for AdaptiveDPI.

#![forbid(unsafe_code)]

mod commands;
#[cfg(windows)]
mod pipe_transport;

pub use commands::clash::ClashAction;
pub use commands::doctor;
#[cfg(windows)]
pub use commands::service::resolve_windivert_package_path;
#[cfg(windows)]
pub use commands::service::resolve_windivert_verifier_script;
#[cfg(all(windows, debug_assertions))]
pub use commands::service::resolve_windivert_verifier_script_for_test;
#[cfg(windows)]
pub use commands::service::WindowsServiceRunner;
pub use commands::service::{
    run_service_command, InstallOptions, InstallReport, ScmState, ServiceCommandRunner,
    ServiceControlError, UninstallReport,
};
pub use commands::update::{
    run_update, P256AttestationTrust, UpdateOptions, UpdateOutcome, WinHttpReleaseTransport,
    PINNED_RELEASE_PUBLIC_KEY,
};
pub use commands::{
    failure, parse, platform_unavailable, render_help, run_with_output, run_with_streams,
    run_with_streams_timeout, run_with_transport, Cli, CliCommand, CliError, ExitCode, RunResult,
    ServiceInstallPlan, ServiceUninstallPlan, IPC_RESPONSE_TIMEOUT, NAMED_PIPE_UNAVAILABLE,
};
#[cfg(windows)]
pub use pipe_transport::{owner_transport, PipeTransport};
