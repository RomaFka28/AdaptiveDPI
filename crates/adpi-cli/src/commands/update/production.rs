//! Production dispatch for `adpi update` on Windows.
//!
//! The updater itself is portable and fully covered by the dry-run tests; this
//! module supplies the three Windows adapters it needs: the SCM-backed service
//! control, a post-install probe that requires the service to be running, and
//! the WinHTTP transport. Every check stays fail-closed: without a pinned key
//! the trust anchor refuses the release before any download.

use std::time::{Duration, Instant};

use adpi_ipc::{
    decode_frame, encode_frame, Command, IpcTransport, RecvFrame, Request, Response,
    PROTOCOL_VERSION,
};
use adpi_service::update::{ReleaseVersion, SelfTestProbe, UpdateError};
use adpi_service::{ServiceControl, ServiceError, ServiceState};
use adpi_win::service_manager::{ServiceControl as ScmControl, ServiceState as ScmState};
use adpi_win::service_manager_windows::WindowsScm;
use serde_json::Value;

use crate::{owner_transport, CliCommand, ExitCode, RunResult, IPC_RESPONSE_TIMEOUT};

use super::{run_update, P256AttestationTrust, UpdateOptions, WinHttpReleaseTransport};
use crate::commands::error_output;

/// How long `start`/`stop` wait for the SCM to reach the target state.
const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the update command against the real SCM, transport and trust anchor.
pub(crate) fn run(command: &CliCommand, json: bool) -> RunResult {
    let options = match UpdateOptions::from_command(command, |name| std::env::var_os(name)) {
        Ok(options) => options,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Usage,
                error_output(json, "usage", &error.to_string()),
            )
        }
    };
    if options.data_root.is_none() {
        return RunResult::failed(
            ExitCode::Runtime,
            error_output(
                json,
                "update_failed",
                "ProgramData is not set; refusing production update without a data root",
            ),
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
    let control = match ScmService::new() {
        Ok(control) => control,
        Err(error) => {
            return RunResult::failed(
                ExitCode::Runtime,
                error_output(json, "update_failed", &error.to_string()),
            )
        }
    };

    let token = super::sanitize_update_token(std::env::var_os(super::UPDATE_TOKEN_ENV));
    match run_update(
        &options,
        WinHttpReleaseTransport::with_token(token),
        &trust,
        control,
        RunningProbe,
    ) {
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

/// Service control backed by the local Windows SCM.
struct ScmService {
    scm: WindowsScm,
}

impl ScmService {
    fn new() -> Result<Self, String> {
        WindowsScm::new()
            .map(|scm| Self { scm })
            .map_err(|error| format!("cannot open the service control manager: {error}"))
    }
}

impl ServiceControl for ScmService {
    fn start(&mut self) -> Result<(), ServiceError> {
        ScmControl::new(&self.scm)
            .start(LIFECYCLE_TIMEOUT)
            .map(|_| ())
            .map_err(map_control_error)
    }

    fn stop(&mut self) -> Result<(), ServiceError> {
        ScmControl::new(&self.scm)
            .stop(LIFECYCLE_TIMEOUT)
            .map(|_| ())
            .map_err(map_control_error)
    }

    fn shutdown(&mut self) -> Result<(), ServiceError> {
        self.stop()
    }

    fn query_state(&mut self) -> Result<ServiceState, ServiceError> {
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
    fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        let scm = WindowsScm::new().map_err(|error| {
            UpdateError::Host(format!("cannot open the service control manager: {error}"))
        })?;
        probe_until_attached(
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
                    if status.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return Err(UpdateError::Host(
                            "self-test failed: service reported fatal pipeline state".to_owned(),
                        ));
                    }
                    if status.get("pipeline").and_then(Value::as_str) == Some("attached") {
                        return Ok(());
                    }
                    let pipeline = status
                        .get("pipeline")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    last_detail = format!("service is Running but pipeline is {pipeline:?}");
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
            Duration::from_millis(20),
            Duration::from_millis(5),
            || Ok(ScmState::Running),
            || Ok(serde_json::json!({"state": "running", "pipeline": "detached"})),
        )
        .expect_err("detached pipeline must fail self-test");
        assert!(error.to_string().contains("detached"), "{error}");
    }

    #[test]
    fn running_scm_with_attach_lag_succeeds_when_pipeline_attaches() {
        let mut polls = 0usize;
        probe_until_attached(
            Duration::from_millis(100),
            Duration::from_millis(1),
            || Ok(ScmState::Running),
            || {
                polls += 1;
                if polls < 3 {
                    Ok(serde_json::json!({"state": "running", "pipeline": "starting"}))
                } else {
                    Ok(serde_json::json!({"state": "running", "pipeline": "attached"}))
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
}
