//! Local service installation and SCM lifecycle commands.
//!
//! The command renderer is independent of Windows: tests inject a runner and
//! never open the real Service Control Manager. Production uses
//! [WindowsServiceRunner], which delegates ordering and rollback to the
//! installer and state transitions to the SCM controller.

use std::ffi::OsString;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

pub use adpi_win::{InstallOptions, InstallReport, ServiceControlError, UninstallReport};

use crate::{Cli, CliCommand, ExitCode, RunResult};

/// Optional absolute path to a local WinDivert .zip package.
///
/// Only a ZIP whose pinned SHA-256/size and package_sha256_verified flag pass
/// is installed. Extracted directories are diagnostic-only and are rejected by
/// service install. When unset, install leaves WinDivert untouched.
pub const WINDIVERT_PACKAGE_ENV: &str = "ADPI_WINDIVERT_PACKAGE";

/// Resolves the caller-supplied WinDivert package path.
///
/// A relative path is rejected because the verifier runs with a different
/// working directory; the caller must pass an absolute path.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a relative, UNC, device, verbatim
/// UNC, network-mapped or reparse-ancestor path.
#[cfg(windows)]
pub fn resolve_windivert_package_path(configured: &Path) -> Result<PathBuf, ServiceControlError> {
    adpi_win::installer_windows::validate_local_filesystem_path(
        configured,
        "the WinDivert package",
    )?;
    Ok(configured.to_path_buf())
}

/// Optional absolute path to the Task 8 verifier script.
///
/// The script must be in the CLI's protected install root (the executable
/// directory). Without this variable the command looks only for
/// scripts/verify-windivert-package.ps1 or verify-windivert-package.ps1 below
/// that root; the current directory and package parent are never searched. A
/// missing verifier makes a requested WinDivert install fail before any write.
pub const WINDIVERT_VERIFIER_ENV: &str = "ADPI_WINDIVERT_VERIFIER";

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
                    let mut value = serde_json::json!({
                        "status": "uninstalled",
                        "install_root": report.install_root,
                        "data_root": report.data_root,
                    });
                    if !report.preserved_files.is_empty() {
                        value["preserved_files"] = serde_json::json!(report.preserved_files);
                    }
                    value.to_string()
                } else {
                    let mut text = format!(
                        "service uninstalled\ninstall_root: {}\ndata_root: {}\n",
                        report.install_root.display(),
                        report.data_root.display(),
                    );
                    for name in &report.preserved_files {
                        text.push_str(&format!("preserved (foreign or modified): {name}\n"));
                    }
                    text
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
        ServiceControlError::MarkedForDeletion => "marked_for_deletion",
        ServiceControlError::DeleteTimeout => "delete_timeout",
        ServiceControlError::Io(_) => "io",
        ServiceControlError::Scm(_) => "scm",
        ServiceControlError::InstallRecord(_) => "install_record",
        ServiceControlError::UninstallFromInstallRoot(_) => "uninstall_from_install_root",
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
    let path = PathBuf::from(value);
    // The value decides where the service binary, the configuration and the
    // install record land, so a relative or UNC path must be refused: a
    // relative path depends on the elevation process CWD and a network share
    // is not the protected local root the installer secures.
    let local_drive = matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_))
    ) && !path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    if !path.is_absolute() || !local_drive {
        return Err(ServiceControlError::Io(format!(
            "{name} must be an absolute local drive path, got {}",
            path.display()
        )));
    }
    // A drive letter says nothing about the medium: a mapped network drive is
    // still `Z:`. The Windows helper checks the real drive type (and refuses a
    // reparse-backed root), so the root the installer secures is local.
    #[cfg(windows)]
    adpi_win::installer_windows::validate_local_filesystem_path(&path, name)?;
    Ok(path)
}

/// Production runner over the Windows installer host and local SCM.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsServiceRunner;

#[cfg(windows)]
impl ServiceCommandRunner for WindowsServiceRunner {
    fn install(&self, options: InstallOptions) -> Result<InstallReport, ServiceControlError> {
        let elevated = {
            use adpi_win::Scm;
            adpi_win::service_manager_windows::WindowsScm::new()?.is_elevated()?
        };
        let host = windows_install_host_with(std::env::var_os(WINDIVERT_PACKAGE_ENV), elevated)?;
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
        // Uninstall does not need the package or verifier: the record drives
        // which files are removed.
        let host = adpi_win::WindowsInstallerHost::new()?;
        let report = adpi_win::Installer::new(&host).uninstall(&options)?;
        // The service removes the block on a clean stop; an installation taken
        // out without one must not leave a stale mapping behind.
        if let Err(error) = adpi_win::hosts_pin::clear() {
            // A closed stderr must not turn a successful uninstall into a
            // panic and exit 101.
            let mut stderr = std::io::stderr();
            let _ = std::io::Write::write_fmt(
                &mut stderr,
                format_args!("dns pin: hosts block removal failed: {error}\n"),
            );
        }
        Ok(report)
    }
}

/// Builds the production host, enabling WinDivert only when the caller
/// supplied a package path.
#[cfg(windows)]
fn windows_install_host_with(
    package: Option<OsString>,
    elevated: bool,
) -> Result<adpi_win::WindowsInstallerHost, ServiceControlError> {
    if !elevated {
        // Check elevation before resolving the package or verifier so a
        // non-admin caller always receives admin_required, never a path error.
        return Err(ServiceControlError::AdminRequired);
    }
    let host = adpi_win::WindowsInstallerHost::new()?;
    let Some(package) = package else {
        return Ok(host);
    };
    let package = resolve_windivert_package_path(&PathBuf::from(package))?;
    let protected_root = std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(Path::to_path_buf))
        .ok_or_else(|| {
            ServiceControlError::Io(
                "the CLI executable has no protected install directory".to_owned(),
            )
        })?;
    let configured = std::env::var_os(WINDIVERT_VERIFIER_ENV).map(PathBuf::from);
    let verifier = resolve_windivert_verifier_script(configured.as_deref(), &protected_root)?;
    Ok(host.with_windivert(package, verifier, protected_root))
}

/// Resolves the Task 8 verifier script in the administrator-protected CLI root.
///
/// Only an explicit absolute path or the two fixed locations below the
/// protected root are accepted. The current working directory and the package
/// parent are never searched, and PowerShell is not resolved through PATH.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a relative, missing, unprotected or
/// outside-root script.
#[cfg(windows)]
pub fn resolve_windivert_verifier_script(
    configured: Option<&Path>,
    protected_root: &Path,
) -> Result<PathBuf, ServiceControlError> {
    resolve_windivert_verifier_script_inner(
        configured,
        protected_root,
        adpi_win::installer_windows::validate_verifier_script,
    )
}

/// Test-only resolver that skips the real ancestor walk.
#[cfg(all(windows, debug_assertions))]
#[doc(hidden)]
pub fn resolve_windivert_verifier_script_for_test(
    configured: Option<&Path>,
    protected_root: &Path,
) -> Result<PathBuf, ServiceControlError> {
    resolve_windivert_verifier_script_inner(
        configured,
        protected_root,
        adpi_win::installer_windows::validate_verifier_script_for_test,
    )
}

#[cfg(windows)]
fn resolve_windivert_verifier_script_inner<Validate>(
    configured: Option<&Path>,
    protected_root: &Path,
    validate: Validate,
) -> Result<PathBuf, ServiceControlError>
where
    Validate: Fn(&Path, &Path) -> Result<PathBuf, ServiceControlError>,
{
    adpi_win::installer_windows::validate_local_filesystem_path(
        protected_root,
        "the verifier protected root",
    )?;
    let script = match configured {
        Some(configured) => {
            adpi_win::installer_windows::validate_local_filesystem_path(
                configured,
                "the verifier script",
            )?;
            configured.to_path_buf()
        }
        None => {
            let candidates = [
                protected_root
                    .join("scripts")
                    .join("verify-windivert-package.ps1"),
                protected_root.join("verify-windivert-package.ps1"),
            ];
            let mut found = None;
            let mut candidate_error = None;
            for candidate in candidates {
                // Validate the full candidate path before is_file so a
                // junction below the protected root is never followed.
                match adpi_win::installer_windows::validate_local_filesystem_path(
                    &candidate,
                    "the WinDivert verifier script",
                ) {
                    Ok(()) => {
                        if candidate.is_file() {
                            found = Some(candidate);
                            break;
                        }
                    }
                    Err(error) => {
                        candidate_error = Some(error);
                        break;
                    }
                }
            }
            match (found, candidate_error) {
                (Some(script), _) => script,
                (None, Some(error)) => return Err(error),
                (None, None) => {
                    return Err(ServiceControlError::Io(format!(
                        "the WinDivert verifier script was not found below the protected install root {}; set {WINDIVERT_VERIFIER_ENV} or ship the verifier with the release",
                        protected_root.display()
                    )))
                }
            }
        }
    };

    validate(&script, protected_root)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use adpi_win::{
        InstallOptions, InstallReport, ServiceControlError, ServiceState, UninstallReport,
    };

    use super::{required_env_dir, run_service_command, ServiceCommandRunner};
    use crate::{Cli, CliCommand, ExitCode};

    /// Runner that refuses every lifecycle command exactly like a non-elevated
    /// production runner does before any SCM or filesystem effect.
    struct RefusingRunner;

    impl ServiceCommandRunner for RefusingRunner {
        fn install(&self, _options: InstallOptions) -> Result<InstallReport, ServiceControlError> {
            Err(ServiceControlError::AdminRequired)
        }

        fn start(&self) -> Result<ServiceState, ServiceControlError> {
            Err(ServiceControlError::AdminRequired)
        }

        fn stop(&self) -> Result<ServiceState, ServiceControlError> {
            Err(ServiceControlError::AdminRequired)
        }

        fn uninstall(
            &self,
            _options: InstallOptions,
        ) -> Result<UninstallReport, ServiceControlError> {
            Err(ServiceControlError::AdminRequired)
        }
    }

    /// The lifecycle refusal contract without elevation.
    ///
    /// CI runners are usually elevated, so the real `adpi-cli` binary cannot
    /// be asked to refuse there without risking a real install. This test
    /// injects the administrative refusal through the same command seam the
    /// production runner uses and pins the document contract the window and
    /// the contract test rely on: exit 1, empty stdout, one JSON error
    /// document on stderr with `code: admin_required`.
    #[test]
    fn lifecycle_refusals_keep_the_error_document_contract() {
        for command in [
            CliCommand::Install,
            CliCommand::Start,
            CliCommand::Stop,
            CliCommand::Uninstall,
        ] {
            let cli = Cli {
                command: command.clone(),
                json: true,
                local: false,
            };
            let result = run_service_command(&cli, &RefusingRunner);
            assert_eq!(
                result.code,
                ExitCode::Runtime,
                "a refused {command:?} must be a runtime error"
            );
            assert!(
                result.stdout.is_empty(),
                "a refused {command:?} must keep stdout empty: {:?}",
                result.stdout
            );
            let document: serde_json::Value = serde_json::from_str(result.stderr.trim())
                .unwrap_or_else(|error| {
                    panic!(
                        "a refused {command:?} must print one JSON document: {error}: {:?}",
                        result.stderr
                    )
                });
            assert_eq!(document["status"], "error", "{command:?}");
            assert_eq!(document["code"], "admin_required", "{command:?}");
            assert!(
                document["message"]
                    .as_str()
                    .is_some_and(|message| message.is_ascii() && !message.is_empty()),
                "{command:?}: {document}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_non_admin_install_fails_before_package_resolution() {
        match super::windows_install_host_with(Some(OsString::from("relative.zip")), false) {
            Err(error) => assert_eq!(error, ServiceControlError::AdminRequired),
            Ok(_) => panic!("a non-admin install must fail before touching the package"),
        }
    }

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

    #[test]
    fn required_program_directories_reject_relative_and_unc_values() {
        for value in ["relative\\AdaptiveDPI", "\\\\server\\share\\AdaptiveDPI"] {
            let error = required_env_dir("ProgramFiles", |_| Some(OsString::from(value)))
                .expect_err("a non-local program directory must fail");
            assert!(matches!(error, ServiceControlError::Io(_)), "{error}");
            assert!(error.to_string().contains("ProgramFiles"), "{error}");
        }
        #[cfg(windows)]
        required_env_dir("ProgramFiles", |_| {
            Some(OsString::from(r"C:\Program Files"))
        })
        .expect("a local absolute path is accepted");
    }
}
