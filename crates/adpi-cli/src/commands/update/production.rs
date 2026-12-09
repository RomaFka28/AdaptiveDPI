//! Production dispatch for `adpi update` on Windows.
//!
//! The updater itself is portable and fully covered by the dry-run tests; this
//! module supplies the three Windows adapters it needs: the SCM-backed service
//! control, a post-install probe that requires the service to be running, and
//! the WinHTTP transport. Every check stays fail-closed: without a pinned key
//! the trust anchor refuses the release before any download.

use std::time::Duration;

use adpi_service::update::{ReleaseVersion, SelfTestProbe, UpdateError};
use adpi_service::{ServiceControl, ServiceError, ServiceState};
use adpi_win::service_manager::{ServiceControl as ScmControl, ServiceState as ScmState};
use adpi_win::service_manager_windows::WindowsScm;

use crate::{CliCommand, ExitCode, RunResult};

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

/// Probe that refuses an update whose service does not come back running.
struct RunningProbe;

impl SelfTestProbe for RunningProbe {
    fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        let scm = WindowsScm::new().map_err(|error| {
            UpdateError::Host(format!("cannot open the service control manager: {error}"))
        })?;
        let state = ScmControl::new(&scm).status().map_err(|error| {
            UpdateError::Host(format!("self-test cannot read service state: {error}"))
        })?;
        if state == ScmState::Running {
            Ok(())
        } else {
            Err(UpdateError::Host(format!(
                "self-test failed: the service is {state:?} instead of Running"
            )))
        }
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
}
