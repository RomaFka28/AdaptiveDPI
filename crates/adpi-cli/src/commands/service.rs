//! Local service installation and SCM lifecycle commands.
//!
//! The command renderer is independent of Windows: tests inject a runner and
//! never open the real Service Control Manager. Production uses
//! [WindowsServiceRunner], which delegates ordering and rollback to the
//! installer and state transitions to the SCM controller.

use std::ffi::OsString;
use std::path::PathBuf;

pub use adpi_win::{InstallOptions, InstallReport, ServiceControlError, UninstallReport};

use crate::{Cli, CliCommand, ExitCode, RunResult};

/// SCM state, kept distinct from the service lifecycle state used by IPC.
pub type ScmState = adpi_win::ServiceState;

/// Executes local service commands behind a testable port.
pub trait ServiceCommandRunner {
    /// Installs the service binary and configuration without starting it.
    fn install(&self, options: InstallOptions) -> Result<InstallReport, ServiceControlError>;
    /// Starts the service and waits for [ScmState::Running].
    fn start(&self) -> Result<ScmState, ServiceControlError>;
    /// Stops the service and waits for [ScmState::Stopped].
    fn stop(&self) -> Result<ScmState, ServiceControlError>;
    /// Stops and removes only the recorded AdaptiveDPI installation.
    fn uninstall(&self, options: InstallOptions) -> Result<UninstallReport, ServiceControlError>;
}

/// Runs one local service command without opening an IPC transport.
///
/// Results go to stdout and errors go to stderr. JSON mode preserves the
/// machine-readable [ServiceControlError] code and emits one error document.
#[must_use]
pub fn run_service_command(cli: &Cli, runner: &dyn ServiceCommandRunner) -> RunResult {
    if cli.local {
        return RunResult::failed(
            ExitCode::Usage,
            super::error_output(
                cli.json,
                "usage",
                "--local is only valid for the doctor command",
            ),
        );
    }

    let result = match &cli.command {
        CliCommand::Install => match current_install_options() {
            Ok(options) => runner.install(options).map(ServiceOutput::Install),
            Err(error) => Err(error),
        },
        CliCommand::Start => runner.start().map(ServiceOutput::State),
        CliCommand::Stop => runner.stop().map(ServiceOutput::State),
        CliCommand::Uninstall => match current_install_options() {
            Ok(options) => runner.uninstall(options).map(ServiceOutput::Uninstall),
            Err(error) => Err(error),
        },
        _ => {
            return RunResult::failed(
                ExitCode::Usage,
                super::error_output(cli.json, "usage", "command is not a local service command"),
            )
        }
    };

    match result {
        Ok(output) => RunResult::ok(ExitCode::Ok, output.render(cli.json)),
        Err(error) => RunResult::failed(
            ExitCode::Runtime,
            super::error_output(cli.json, error_code(&error), &error_message(cli, &error)),
        ),
    }
}

enum ServiceOutput {
    Install(InstallReport),
    State(ScmState),
    Uninstall(UninstallReport),
}

impl ServiceOutput {
    fn render(self, json: bool) -> String {
        match self {
            Self::Install(report) => {
                if json {
                    serde_json::json!({
                        "status": "installed",
                        "install_root": report.install_root,
                        "data_root": report.data_root,
                        "state": state_name(report.service_state),
                    })
                    .to_string()
                } else {
                    format!(
                        "service installed\ninstall_root: {}\ndata_root: {}\nstate: {}\n",
                        report.install_root.display(),
                        report.data_root.display(),
                        state_name(report.service_state),
                    )
                }
            }
            Self::State(state) => {
                if json {
                    serde_json::json!({"status": "ok", "state": state_name(state)}).to_string()
                } else {
                    format!("service state: {}\n", state_name(state))
                }
            }
            Self::Uninstall(report) => {
                if json {
                    serde_json::json!({
                        "status": "uninstalled",
                        "install_root": report.install_root,
                        "data_root": report.data_root,
                    })
                    .to_string()
                } else {
                    format!(
                        "service uninstalled\ninstall_root: {}\ndata_root: {}\n",
                        report.install_root.display(),
                        report.data_root.display(),
                    )
                }
            }
        }
    }
}

fn state_name(state: ScmState) -> &'static str {
    match state {
        ScmState::NotInstalled => "not_installed",
        ScmState::StartPending => "start_pending",
        ScmState::Running => "running",
        ScmState::PausePending => "pause_pending",
        ScmState::Paused => "paused",
        ScmState::ContinuePending => "continue_pending",
        ScmState::StopPending => "stop_pending",
        ScmState::Stopped => "stopped",
    }
}

fn error_code(error: &ServiceControlError) -> &'static str {
    match error {
        ServiceControlError::AdminRequired => "admin_required",
        ServiceControlError::AlreadyInstalled => "already_installed",
        ServiceControlError::NotFound => "not_installed",
        ServiceControlError::InvalidConfig(_) => "invalid_config",
        ServiceControlError::InvalidState { .. } => "invalid_state",
        ServiceControlError::StartTimeout(_) => "start_timeout",
        ServiceControlError::StopTimeout(_) => "stop_timeout",
        ServiceControlError::Io(_) => "io",
        ServiceControlError::Scm(_) => "scm",
        ServiceControlError::InstallRecord(_) => "install_record",
    }
}

fn error_message(cli: &Cli, error: &ServiceControlError) -> String {
    if matches!(&cli.command, CliCommand::Start)
        && matches!(
            error,
            ServiceControlError::InvalidState {
                actual: ScmState::Paused,
                ..
            }
        )
    {
        return format!("{error}; run 'adpi resume' before 'adpi start'");
    }
    error.to_string()
}

fn current_install_options() -> Result<InstallOptions, ServiceControlError> {
    let executable = std::env::current_exe().map_err(|error| {
        ServiceControlError::Io(format!("cannot locate the CLI executable: {error}"))
    })?;
    let source_dir = executable.parent().ok_or_else(|| {
        ServiceControlError::Io("the CLI executable has no package directory".to_owned())
    })?;
    Ok(InstallOptions {
        source_dir: source_dir.to_path_buf(),
        program_files_dir: required_env_dir("ProgramFiles", |name| std::env::var_os(name))?,
        program_data_dir: required_env_dir("ProgramData", |name| std::env::var_os(name))?,
    })
}

fn required_env_dir<Env>(name: &str, env: Env) -> Result<PathBuf, ServiceControlError>
where
    Env: FnOnce(&str) -> Option<OsString>,
{
    let value = env(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ServiceControlError::Io(format!("{name} is not set")))?;
    Ok(PathBuf::from(value))
}

/// Production runner over the Windows installer host and local SCM.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsServiceRunner;

#[cfg(windows)]
impl ServiceCommandRunner for WindowsServiceRunner {
    fn install(&self, options: InstallOptions) -> Result<InstallReport, ServiceControlError> {
        let host = adpi_win::WindowsInstallerHost::new()?;
        adpi_win::Installer::new(&host).install(&options)
    }

    fn start(&self) -> Result<ScmState, ServiceControlError> {
        let scm = adpi_win::service_manager_windows::WindowsScm::new()?;
        adpi_win::ServiceControl::new(&scm).start(adpi_win::SERVICE_WAIT_TIMEOUT)
    }

    fn stop(&self) -> Result<ScmState, ServiceControlError> {
        let scm = adpi_win::service_manager_windows::WindowsScm::new()?;
        adpi_win::ServiceControl::new(&scm).stop(adpi_win::SERVICE_WAIT_TIMEOUT)
    }

    fn uninstall(&self, options: InstallOptions) -> Result<UninstallReport, ServiceControlError> {
        let host = adpi_win::WindowsInstallerHost::new()?;
        adpi_win::Installer::new(&host).uninstall(&options)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use adpi_win::ServiceControlError;

    use super::required_env_dir;

    #[test]
    fn required_program_directories_reject_missing_and_empty_values() {
        for name in ["ProgramFiles", "ProgramData"] {
            let missing = required_env_dir(name, |_| None)
                .expect_err("a missing program directory must fail");
            assert!(matches!(missing, ServiceControlError::Io(_)));
            assert!(missing.to_string().contains(name), "{missing}");

            let empty = required_env_dir(name, |_| Some(OsString::new()))
                .expect_err("an empty program directory must fail");
            assert!(matches!(empty, ServiceControlError::Io(_)));
            assert!(empty.to_string().contains(name), "{empty}");
        }
    }
}
