//! Production dispatch for `adpi update` on Windows.
//!
//! The updater itself is portable and fully covered by the dry-run tests; this
//! module supplies the three Windows adapters it needs: the SCM-backed service
//! control, a post-install probe that requires the service to be running, and
//! the WinHTTP transport. Every check stays fail-closed: without a pinned key
//! the trust anchor refuses the release before any download.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant};

use adpi_ipc::{
    decode_frame, encode_frame, Command, IpcTransport, RecvFrame, Request, Response,
    PROTOCOL_VERSION,
};
use adpi_service::update::{
    InstallRoot, ReleaseVersion, SelfTestProbe, ServiceUpdateHost, UpdateError,
};
use adpi_service::{ServiceControl, ServiceError, ServiceState};
use adpi_win::installer::PRODUCT_NAME;
use adpi_win::installer_windows::{system_program_data_directory, validate_local_filesystem_path};
use adpi_win::service_manager::{Scm, ServiceControl as ScmControl, ServiceState as ScmState};
use adpi_win::service_manager_windows::WindowsScm;
use serde_json::Value;

use crate::{owner_transport, CliCommand, ExitCode, RunResult, IPC_RESPONSE_TIMEOUT};

use super::{
    run_apply_staged, run_setup_update_for_versions, run_update, run_update_with_handoff,
    HandoffOutcome, P256AttestationTrust, StagedHandoff, UpdateOptions, UpdateOutcome,
    WinHttpReleaseTransport,
};
use crate::commands::error_output;

/// How long `start`/`stop` wait for the SCM to reach the target state.
const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the update command against the real SCM, transport and trust anchor.
pub(crate) fn run(command: &CliCommand, json: bool) -> RunResult {
    if matches!(command, CliCommand::UpdateSetup) {
        return run_setup(json);
    }
    let mut options = match UpdateOptions::from_command(command, |name| std::env::var_os(name)) {
        Ok(options) => options,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Usage,
                error_output(json, "usage", &error.to_string()),
            )
        }
    };
    let Some(data_root) =
        system_program_data_directory().map(|directory| directory.join(PRODUCT_NAME))
    else {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "update_failed",
                "cannot resolve the system ProgramData directory",
            ),
        );
    };
    if let Err(error) = validate_local_filesystem_path(&data_root, "updater data root") {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(json, "update_failed", &error.to_string()),
        );
    }
    if matches!(command, CliCommand::UpdateRecover) {
        return recover(&options.install_root, &data_root, json);
    }
    if !options.check {
        if let Ok(false) = WindowsScm::new().and_then(|scm| scm.is_elevated()) {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "admin_required", "administrator rights are required"),
            );
        }
    }
    options.data_root = Some(data_root);
    let trust = match P256AttestationTrust::production() {
        Ok(trust) => trust,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_unavailable", &error.to_string()),
            )
        }
    };
    let control = match ScmService::new(&options.install_root) {
        Ok(control) => control,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_failed", &error.to_string()),
            )
        }
    };

    if let CliCommand::UpdateApplyStaged(attempt_dir) = command {
        if let Err(error) = validate_local_filesystem_path(attempt_dir, "updater staged attempt") {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_failed", &error.to_string()),
            );
        }
        return match run_apply_staged(&options, attempt_dir, &trust, control, RunningProbe) {
            Ok(outcome) => {
                let output = if json {
                    outcome.to_json()
                } else {
                    outcome.summary()
                };
                RunResult::ok(outcome.exit_code(), output)
            }
            Err(error) => RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_failed", &error.to_string()),
            ),
        };
    }

    let token = super::sanitize_update_token(std::env::var_os(super::UPDATE_TOKEN_ENV));
    let result = if options.check {
        run_update(
            &options,
            WinHttpReleaseTransport::with_token(token),
            &trust,
            control,
            RunningProbe,
        )
    } else {
        run_update_with_handoff(
            &options,
            WinHttpReleaseTransport::with_token(token),
            &trust,
            control,
            RunningProbe,
            &mut WindowsStagedHandoff,
        )
    };
    match result {
        Ok(outcome) => {
            let output = if json {
                outcome.to_json()
            } else {
                outcome.summary()
            };
            RunResult::ok(outcome.exit_code(), output)
        }
        Err(error) => RunResult::failed(
            ExitCode::Runtime,
            error_output(json, "update_failed", &error.to_string()),
        ),
    }
}

/// Launches the verified staged `adpi-cli.exe` directly without a shell or window.
struct WindowsStagedHandoff;

impl StagedHandoff for WindowsStagedHandoff {
    fn run(
        &mut self,
        staged_cli: &Path,
        attempt_dir: &Path,
        options: &UpdateOptions,
    ) -> Result<HandoffOutcome, UpdateError> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = ProcessCommand::new(staged_cli)
            .args(["--json", "update", "--apply-staged"])
            .arg(attempt_dir)
            .env(super::INSTALL_ROOT_ENV, &options.install_root)
            .env(super::STAGING_DIR_ENV, &options.staging_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|error| {
                UpdateError::Host(format!(
                    "failed to launch staged CLI {}: {error}",
                    staged_cli.display()
                ))
            })?;
        if output.status.code() == Some(ExitCode::Usage.code()) {
            return Ok(HandoffOutcome::Unsupported);
        }
        let stdout = String::from_utf8(output.stdout).map_err(|error| {
            UpdateError::Host(format!("staged CLI returned non-UTF-8 stdout: {error}"))
        })?;
        UpdateOutcome::from_json(&stdout)
            .map(HandoffOutcome::Completed)
            .map_err(|error| {
                let stderr = String::from_utf8_lossy(&output.stderr);
                UpdateError::Host(format!(
                    "staged CLI failed (exit {:?}): {error}; stderr: {}",
                    output.status.code(),
                    stderr.trim()
                ))
            })
    }
}

fn run_setup(json: bool) -> RunResult {
    let cli_version = match ReleaseVersion::parse(env!("CARGO_PKG_VERSION")) {
        Ok(version) => version,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_failed", &error.to_string()),
            )
        }
    };
    let install_root = match std::env::var_os(super::INSTALL_ROOT_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        Some(path) => {
            if let Err(error) = validate_local_filesystem_path(&path, "updater install root") {
                return RunResult::failed(
                    ExitCode::Runtime,
                    error_output(json, "update_failed", &error.to_string()),
                );
            }
            Some(path)
        }
        None => std::env::var_os("ProgramFiles")
            .filter(|value| !value.is_empty())
            .map(|value| PathBuf::from(value).join(PRODUCT_NAME)),
    };
    let data_root = system_program_data_directory().map(|directory| directory.join(PRODUCT_NAME));
    let installed_version = install_root.as_deref().and_then(|root| {
        let mut installer = InstallRoot::new(root);
        if let Some(data) = data_root.as_deref() {
            installer = installer.with_data_root(data);
        }
        installer.effective_installed_version().ok().flatten()
    });
    // Never allow downloading an installer older than max(cli_version, installed_version).
    // Equal-to-max is allowed only when one component lags behind the other.
    let other_version = installed_version.unwrap_or(cli_version);
    let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    else {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "update_failed",
                "cannot resolve LOCALAPPDATA directory for setup download",
            ),
        );
    };
    let dest_dir = local_app_data.join(PRODUCT_NAME).join("updates");
    if let Err(error) = validate_local_filesystem_path(&dest_dir, "setup update directory") {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(json, "update_failed", &error.to_string()),
        );
    }
    let trust = match P256AttestationTrust::production() {
        Ok(trust) => trust,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_unavailable", &error.to_string()),
            )
        }
    };
    let token = super::sanitize_update_token(std::env::var_os(super::UPDATE_TOKEN_ENV));
    match run_setup_update_for_versions(
        &cli_version,
        &other_version,
        WinHttpReleaseTransport::with_token(token),
        &trust,
        &dest_dir,
    ) {
        Ok(outcome) => {
            let output = if json {
                outcome.to_json()
            } else {
                outcome.summary()
            };
            RunResult::ok(ExitCode::Ok, output)
        }
        Err(UpdateError::MissingAsset(name)) if name == adpi_service::update::SETUP_MANIFEST_ASSET => {
            RunResult::failed(
                ExitCode::Runtime,
                error_output(
                    json,
                    "setup_manifest_unavailable",
                    "в последнем релизе нет подписанного setup-release.json; скачайте AdaptiveDPI-Setup.exe со страницы релизов",
                ),
            )
        }
        Err(error) => RunResult::failed(
            ExitCode::Runtime,
            error_output(json, "update_failed", &error.to_string()),
        ),
    }
}

fn recover(install_root: &Path, data_root: &Path, json: bool) -> RunResult {
    let result = (|| {
        let control = ScmService::new(install_root)?;
        let installation = InstallRoot::new(install_root).with_data_root(data_root);
        ServiceUpdateHost::new(control, installation, RunningProbe)
            .recover_interrupted_update()
            .map_err(|error| error.to_string())
    })();
    match result {
        Ok(()) => RunResult::ok(
            ExitCode::Ok,
            if json {
                r#"{"status":"recovered"}"#.to_owned()
            } else {
                "Interrupted update recovered".to_owned()
            },
        ),
        Err(error) => RunResult::failed(
            ExitCode::Runtime,
            error_output(json, "recovery_failed", &error),
        ),
    }
}

/// Service control backed by the local Windows SCM.
struct ScmService {
    scm: WindowsScm,
    root: PathBuf,
}

impl ScmService {
    fn new(root: &Path) -> Result<Self, String> {
        let scm = WindowsScm::new()
            .map_err(|error| format!("cannot open the service control manager: {error}"))?;
        let control = Self {
            scm,
            root: root.to_owned(),
        };
        control
            .verify_registered_root()
            .map_err(|error| error.to_string())?;
        Ok(control)
    }

    fn verify_registered_root(&self) -> Result<(), ServiceError> {
        let image = self
            .scm
            .configured_executable()
            .map_err(map_control_error)?;
        validate_service_image(&self.root, &image).map_err(ServiceError::Control)
    }
}

fn validate_service_image(root: &Path, image: &Path) -> Result<(), String> {
    use adpi_win::installer_windows::validate_local_filesystem_path;

    validate_local_filesystem_path(root, "updater install root")
        .map_err(|error| error.to_string())?;
    validate_local_filesystem_path(image, "registered service executable")
        .map_err(|error| error.to_string())?;
    let root = root.canonicalize().map_err(|error| error.to_string())?;
    let parent = image.parent().and_then(|path| path.canonicalize().ok());
    let valid_name = image
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("adpi-service.exe"));
    if parent.as_deref() != Some(root.as_path()) || !valid_name {
        return Err(
            "registered service executable is outside the expected installation".to_owned(),
        );
    }
    Ok(())
}

impl ServiceControl for ScmService {
    fn start(&mut self) -> Result<(), ServiceError> {
        self.verify_registered_root()?;
        ScmControl::new(&self.scm)
            .start(LIFECYCLE_TIMEOUT)
            .map(|_| ())
            .map_err(map_control_error)
    }

    fn stop(&mut self) -> Result<(), ServiceError> {
        self.verify_registered_root()?;
        ScmControl::new(&self.scm)
            .stop(LIFECYCLE_TIMEOUT)
            .map(|_| ())
            .map_err(map_control_error)
    }

    fn shutdown(&mut self) -> Result<(), ServiceError> {
        self.stop()
    }

    fn query_state(&mut self) -> Result<ServiceState, ServiceError> {
        self.verify_registered_root()?;
        ScmControl::new(&self.scm)
            .status()
            .map_err(map_control_error)
            .and_then(map_state)
    }
}

/// Maximum wait for SCM Running + IPC `pipeline == "attached"` after restart.
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Interval between self-test polls during WinDivert attach lag.
const SELF_TEST_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Probe that refuses an update whose service does not come back running with
/// an attached bypass pipeline.
struct RunningProbe;

impl SelfTestProbe for RunningProbe {
    fn confirm_running_version(&self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        let value = query_ipc_status().map_err(|error| {
            UpdateError::Host(format!("cannot read running service version: {error}"))
        })?;
        let status: adpi_ipc::readiness::ServiceReadiness =
            serde_json::from_value(value).map_err(|error| {
                UpdateError::Host(format!("invalid running service status: {error}"))
            })?;
        if status.state != "running" || !status.matches_version(&version.to_string()) {
            return Err(UpdateError::Host(format!(
                "running service reports version {:?}, expected {version}",
                status.version
            )));
        }
        Ok(())
    }

    fn self_test(&self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        let scm = WindowsScm::new().map_err(|error| {
            UpdateError::Host(format!("cannot open the service control manager: {error}"))
        })?;
        probe_until_attached(
            &version.to_string(),
            SELF_TEST_TIMEOUT,
            SELF_TEST_POLL_INTERVAL,
            || {
                ScmControl::new(&scm).status().map_err(|error| {
                    UpdateError::Host(format!("self-test cannot read service state: {error}"))
                })
            },
            query_ipc_status,
        )
    }
}

fn query_ipc_status() -> Result<Value, String> {
    let mut transport = owner_transport(None, None).map_err(|error| error.to_string())?;
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 1,
        command: Command::Status,
    };
    let request_json = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    let frame = encode_frame(request_json.as_bytes()).map_err(|e| e.to_string())?;
    transport.send_frame(&frame).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + IPC_RESPONSE_TIMEOUT;
    match transport
        .recv_frame_until(deadline)
        .map_err(|e| e.to_string())?
    {
        RecvFrame::Frame(raw) => {
            let payload = decode_frame(&raw).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(payload).map_err(|e| e.to_string())?;
            let response = Response::from_json(text).map_err(|e| e.to_string())?;
            let response = response
                .expect_for(request.request_id)
                .map_err(|e| e.to_string())?;
            response.result.map_err(|e| e.message)
        }
        RecvFrame::WouldBlock => Err("IPC status timed out".to_owned()),
        RecvFrame::Closed => Err("IPC pipe closed".to_owned()),
    }
}

fn probe_until_attached<ScmFn, IpcFn>(
    expected_version: &str,
    timeout: Duration,
    poll_interval: Duration,
    mut scm_fn: ScmFn,
    mut ipc_fn: IpcFn,
) -> Result<(), UpdateError>
where
    ScmFn: FnMut() -> Result<ScmState, UpdateError>,
    IpcFn: FnMut() -> Result<Value, String>,
{
    let deadline = Instant::now() + timeout;
    let mut last_detail;
    loop {
        let state = scm_fn()?;
        match state {
            ScmState::Running => match ipc_fn() {
                Ok(status) => {
                    let status = match serde_json::from_value::<adpi_ipc::readiness::ServiceReadiness>(
                        status,
                    ) {
                        Ok(status) => status,
                        Err(error) => {
                            last_detail = format!("invalid IPC status: {error}");
                            if Instant::now() >= deadline {
                                return Err(UpdateError::Host(format!(
                                    "self-test failed: {last_detail}"
                                )));
                            }
                            std::thread::sleep(poll_interval);
                            continue;
                        }
                    };
                    if status.fatal {
                        return Err(UpdateError::Host(
                            "self-test failed: service reported fatal pipeline state".to_owned(),
                        ));
                    }
                    if status.is_deployment_ready(expected_version) {
                        return Ok(());
                    }
                    last_detail = format!(
                        "service status is {:?}, pipeline is {:?}, version is {:?} (expected {expected_version})",
                        status.state, status.pipeline, status.version
                    );
                }
                Err(error) => {
                    last_detail = format!("service is Running but IPC status failed: {error}");
                }
            },
            ScmState::StartPending | ScmState::ContinuePending => {
                last_detail = format!("service is still {state:?}");
            }
            other => {
                return Err(UpdateError::Host(format!(
                    "self-test failed: the service is {other:?} instead of Running"
                )));
            }
        }
        if Instant::now() >= deadline {
            return Err(UpdateError::Host(format!(
                "self-test failed: {last_detail}"
            )));
        }
        std::thread::sleep(poll_interval);
    }
}

/// Maps the SCM view onto the updater lifecycle states.
///
/// A missing service is refused instead of reported as stopped: the updater
/// would otherwise replace files and only fail when it tries to start the
/// service. Pending transitions never look stopped, so files are not swapped
/// while the binary may still be mapped.
fn map_state(state: ScmState) -> Result<ServiceState, ServiceError> {
    Ok(match state {
        ScmState::Running | ScmState::StartPending | ScmState::ContinuePending => {
            ServiceState::Running
        }
        ScmState::Paused | ScmState::PausePending => ServiceState::Paused,
        ScmState::StopPending => ServiceState::Stopping,
        ScmState::Stopped => ServiceState::Stopped,
        ScmState::NotInstalled => {
            return Err(ServiceError::Control(
                "the AdaptiveDPI service is not installed; install the service first".to_owned(),
            ))
        }
    })
}

fn map_control_error(error: adpi_win::service_manager::ServiceControlError) -> ServiceError {
    ServiceError::Control(error.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn registered_service_image_must_belong_to_the_selected_install_root() {
        let parent = std::env::temp_dir().join(format!("adpi-scm-image-{}", std::process::id()));
        let root = parent.join("installed");
        let foreign = parent.join("other");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        assert!(super::validate_service_image(&root, &root.join("ADPI-SERVICE.EXE")).is_ok());
        assert!(super::validate_service_image(&root, &foreign.join("adpi-service.exe")).is_err());
        assert!(super::validate_service_image(&root, &root.join("unrelated.exe")).is_err());
        std::fs::remove_dir_all(parent).unwrap();
    }

    use super::*;

    #[test]
    fn a_missing_service_is_refused_instead_of_looking_stopped() {
        let error = map_state(ScmState::NotInstalled).unwrap_err();
        assert!(
            matches!(&error, ServiceError::Control(message) if message.contains("install the service first")),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn running_scm_with_detached_pipeline_fails_self_test() {
        let error = probe_until_attached(
            "1.2.3",
            Duration::from_millis(20),
            Duration::from_millis(5),
            || Ok(ScmState::Running),
            || Ok(serde_json::json!({"state": "running", "pipeline": "detached", "fatal": false, "version": "1.2.3"})),
        )
        .expect_err("detached pipeline must fail self-test");
        assert!(error.to_string().contains("detached"), "{error}");
    }

    #[test]
    fn running_scm_with_attach_lag_succeeds_when_pipeline_attaches() {
        let mut polls = 0usize;
        probe_until_attached(
            "1.2.3",
            Duration::from_millis(100),
            Duration::from_millis(1),
            || Ok(ScmState::Running),
            || {
                polls += 1;
                if polls < 3 {
                    Ok(serde_json::json!({"state": "running", "pipeline": "starting", "fatal": false, "version": "1.2.3"}))
                } else {
                    Ok(serde_json::json!({"state": "running", "pipeline": "attached", "fatal": false, "version": "1.2.3"}))
                }
            },
        )
        .expect("attach lag within budget succeeds");
        assert_eq!(polls, 3);
    }

    #[test]
    fn running_scm_with_fatal_true_fails_immediately() {
        let mut polls = 0usize;
        let error = probe_until_attached(
            "1.2.3",
            Duration::from_secs(5),
            Duration::from_millis(50),
            || Ok(ScmState::Running),
            || {
                polls += 1;
                Ok(serde_json::json!({"state": "running", "pipeline": "detached", "fatal": true}))
            },
        )
        .expect_err("fatal flag must fail immediately");
        assert_eq!(polls, 1);
        assert!(error.to_string().contains("fatal"), "{error}");
    }

    #[test]
    fn self_test_rejects_stale_unknown_or_malformed_status() {
        for status in [
            serde_json::json!({"state":"running","pipeline":"attached","fatal":false,"version":"1.2.2"}),
            serde_json::json!({"state":"running","pipeline":"attached","fatal":false}),
            serde_json::json!({"state":"running","pipeline":"attached","version":"1.2.3"}),
            serde_json::json!({"state":"stopped","pipeline":"attached","fatal":false,"version":"1.2.3"}),
            serde_json::json!({"state":"running","pipeline":"attached","fatal":"false","version":"1.2.3"}),
        ] {
            assert!(
                probe_until_attached(
                    "1.2.3",
                    Duration::ZERO,
                    Duration::ZERO,
                    || Ok(ScmState::Running),
                    || Ok(status.clone()),
                )
                .is_err(),
                "{status}"
            );
        }
    }
}
