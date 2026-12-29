//! Contract tests for the pure SCM port and the service controller.
//!
//! The fake backend records every call and can script query responses, so the
//! tests pin the whole transition table: elevation before the first SCM call,
//! no repeated start/stop, immediate failure on terminal states, a single
//! requery after a failed command, and multi-iteration waits. Wall-clock time
//! is not injectable, so waits are asserted through the recorded call sequence
//! instead of elapsed time.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use adpi_win::service_manager::{
    Scm, ServiceControl, ServiceControlError, ServiceState, SERVICE_POLL_INTERVAL,
    SERVICE_WAIT_TIMEOUT,
};

fn ok(state: ServiceState) -> Result<ServiceState, ServiceControlError> {
    Ok(state)
}

fn failed(error: ServiceControlError) -> Result<ServiceState, ServiceControlError> {
    Err(error)
}

#[derive(Debug)]
struct FakeScm {
    elevated: bool,
    state: Mutex<ServiceState>,
    /// Если очередь не пуста, query забирает следующий ответ и обновляет state.
    script: Mutex<VecDeque<Result<ServiceState, ServiceControlError>>>,
    calls: Mutex<Vec<&'static str>>,
    on_start: Option<ServiceState>,
    on_stop: Option<ServiceState>,
    start_error: Option<ServiceControlError>,
    stop_error: Option<ServiceControlError>,
}

impl Default for FakeScm {
    fn default() -> Self {
        Self {
            elevated: false,
            state: Mutex::new(ServiceState::Stopped),
            script: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
            on_start: None,
            on_stop: None,
            start_error: None,
            stop_error: None,
        }
    }
}

impl FakeScm {
    fn elevated() -> Self {
        Self {
            elevated: true,
            ..Self::default()
        }
    }

    fn starting_at(state: ServiceState) -> Self {
        Self {
            state: Mutex::new(state),
            ..Self::elevated()
        }
    }

    fn starting_to(self, state: ServiceState) -> Self {
        Self {
            on_start: Some(state),
            ..self
        }
    }

    fn stopping_to(self, state: ServiceState) -> Self {
        Self {
            on_stop: Some(state),
            ..self
        }
    }

    fn failing_start(self, error: ServiceControlError) -> Self {
        Self {
            start_error: Some(error),
            ..self
        }
    }

    fn failing_stop(self, error: ServiceControlError) -> Self {
        Self {
            stop_error: Some(error),
            ..self
        }
    }

    fn scripted(
        self,
        results: impl IntoIterator<Item = Result<ServiceState, ServiceControlError>>,
    ) -> Self {
        Self {
            script: Mutex::new(results.into_iter().collect()),
            ..self
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("call log").clone()
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().expect("call log").push(call);
    }
}

impl Scm for FakeScm {
    fn is_elevated(&self) -> Result<bool, ServiceControlError> {
        self.record("is_elevated");
        Ok(self.elevated)
    }

    fn query(&self) -> Result<ServiceState, ServiceControlError> {
        self.record("query");
        let scripted = self.script.lock().expect("query script").pop_front();
        match scripted {
            Some(Ok(state)) => {
                *self.state.lock().expect("service state") = state;
                Ok(state)
            }
            Some(Err(error)) => Err(error),
            None => Ok(*self.state.lock().expect("service state")),
        }
    }

    fn create(&self, _executable_path: &Path) -> Result<(), ServiceControlError> {
        self.record("create");
        Ok(())
    }

    fn start(&self) -> Result<(), ServiceControlError> {
        self.record("start");
        if let Some(error) = &self.start_error {
            return Err(error.clone());
        }
        if let Some(state) = self.on_start {
            *self.state.lock().expect("service state") = state;
        }
        Ok(())
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        self.record("stop");
        if let Some(error) = &self.stop_error {
            return Err(error.clone());
        }
        if let Some(state) = self.on_stop {
            *self.state.lock().expect("service state") = state;
        }
        Ok(())
    }

    fn delete(&self) -> Result<(), ServiceControlError> {
        self.record("delete");
        Ok(())
    }
}

#[test]
fn start_reaches_running() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).starting_to(ServiceState::Running);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(1))
        .expect("start succeeds");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "start", "query"]);
}

#[test]
fn start_timeout_returns_actual_state() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).starting_to(ServiceState::StartPending);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(Duration::from_millis(150))
        .expect_err("a pending start must not report success");

    assert_eq!(
        error,
        ServiceControlError::StartTimeout(ServiceState::StartPending)
    );
}

#[test]
fn automatic_restart_waits_for_confirmed_stop_after_acceptance() {
    for state in [ServiceState::Stopped, ServiceState::StopPending] {
        let scm = FakeScm::starting_at(ServiceState::Running).stopping_to(state);
        let result = ServiceControl::new(&scm).stop_running_for_restart(Duration::ZERO);
        let expected = match state {
            ServiceState::Stopped => Ok(ServiceState::Stopped),
            _ => Err(ServiceControlError::StopTimeout(state)),
        };
        assert_eq!(result, expected);
        assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
    }
}

#[test]
fn stop_reaches_stopped() {
    let scm = FakeScm::starting_at(ServiceState::Running).stopping_to(ServiceState::Stopped);
    let control = ServiceControl::new(&scm);

    let state = control.stop(Duration::from_secs(1)).expect("stop succeeds");

    assert_eq!(state, ServiceState::Stopped);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
}

#[test]
fn stop_timeout_returns_actual_state() {
    let scm = FakeScm::starting_at(ServiceState::Running).stopping_to(ServiceState::StopPending);
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(Duration::from_millis(150))
        .expect_err("a pending stop must not report success");

    assert_eq!(
        error,
        ServiceControlError::StopTimeout(ServiceState::StopPending)
    );
}

#[test]
fn start_when_already_running_is_noop() {
    let scm = FakeScm::starting_at(ServiceState::Running);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(1))
        .expect("start is a no-op");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(scm.calls(), vec!["is_elevated", "query"]);
}

#[test]
fn stop_when_already_stopped_is_noop() {
    let scm = FakeScm::starting_at(ServiceState::Stopped);
    let control = ServiceControl::new(&scm);

    let state = control
        .stop(Duration::from_secs(1))
        .expect("stop is a no-op");

    assert_eq!(state, ServiceState::Stopped);
    assert_eq!(scm.calls(), vec!["is_elevated", "query"]);
}

#[test]
fn non_admin_start_is_rejected_before_scm_call() {
    let scm = FakeScm::default();
    let control = ServiceControl::new(&scm);

    let error = control
        .start(Duration::from_secs(1))
        .expect_err("an unelevated caller must be rejected");

    assert_eq!(error, ServiceControlError::AdminRequired);
    assert_eq!(scm.calls(), vec!["is_elevated"]);
}

#[test]
fn non_admin_stop_is_rejected_before_scm_call() {
    let scm = FakeScm::default();
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(Duration::from_secs(1))
        .expect_err("an unelevated caller must be rejected");

    assert_eq!(error, ServiceControlError::AdminRequired);
    assert_eq!(scm.calls(), vec!["is_elevated"]);
}

#[test]
fn query_distinguishes_not_installed_from_other_errors() {
    let missing = FakeScm::starting_at(ServiceState::Stopped)
        .scripted([failed(ServiceControlError::NotFound)]);
    let control = ServiceControl::new(&missing);
    assert_eq!(
        control.status().expect("missing service is a state"),
        ServiceState::NotInstalled
    );

    let broken = FakeScm::starting_at(ServiceState::Stopped)
        .scripted([failed(ServiceControlError::Scm("access denied".to_owned()))]);
    let control = ServiceControl::new(&broken);
    assert_eq!(
        control.status().expect_err("other SCM errors surface"),
        ServiceControlError::Scm("access denied".to_owned())
    );
}

#[test]
fn start_from_start_pending_waits_for_running() {
    let scm = FakeScm::starting_at(ServiceState::StartPending)
        .scripted([ok(ServiceState::StartPending), ok(ServiceState::Running)]);
    let control = ServiceControl::new(&scm);

    let state = control.start(Duration::from_secs(1)).expect("start waits");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "query"],
        "an in-flight start must not be issued again"
    );
}

#[test]
fn start_from_stop_pending_waits_for_stopped_first() {
    let scm = FakeScm::starting_at(ServiceState::StopPending).scripted([
        ok(ServiceState::StopPending),
        ok(ServiceState::StopPending),
        ok(ServiceState::Stopped),
        ok(ServiceState::Running),
    ]);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(1))
        .expect("start waits for the stop to finish");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "query", "query", "start", "query"]
    );
}

#[test]
fn start_from_stop_pending_succeeds_when_another_actor_starts_it() {
    let scm = FakeScm::starting_at(ServiceState::StopPending)
        .scripted([ok(ServiceState::StopPending), ok(ServiceState::Running)]);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(1))
        .expect("Running observed while waiting for Stopped is a success");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "query"],
        "the controller must not start a service that is already running"
    );
}

#[test]
fn stop_from_pending_states_reaches_stopped() {
    for state in [
        ServiceState::StartPending,
        ServiceState::PausePending,
        ServiceState::Paused,
        ServiceState::ContinuePending,
    ] {
        let scm = FakeScm::starting_at(state).stopping_to(ServiceState::Stopped);
        let control = ServiceControl::new(&scm);

        let reached = control
            .stop(Duration::from_secs(1))
            .unwrap_or_else(|error| panic!("stop from {state:?} failed: {error}"));

        assert_eq!(reached, ServiceState::Stopped);
        assert_eq!(
            scm.calls(),
            vec!["is_elevated", "query", "stop", "query"],
            "stop from {state:?}"
        );
    }
}

#[test]
fn start_from_paused_states_is_invalid() {
    for state in [
        ServiceState::PausePending,
        ServiceState::Paused,
        ServiceState::ContinuePending,
    ] {
        let scm = FakeScm::starting_at(state);
        let control = ServiceControl::new(&scm);

        let error = control
            .start(Duration::from_secs(1))
            .expect_err("start from a pause transition must be rejected");

        assert_eq!(
            error,
            ServiceControlError::InvalidState {
                expected: ServiceState::Stopped,
                actual: state,
            }
        );
        assert_eq!(scm.calls(), vec!["is_elevated", "query"]);
    }
}

#[test]
fn missing_service_is_not_found_for_start_and_stop() {
    let scm = FakeScm::starting_at(ServiceState::NotInstalled);
    let control = ServiceControl::new(&scm);
    assert_eq!(
        control
            .start(Duration::from_secs(1))
            .expect_err("start of a missing service fails"),
        ServiceControlError::NotFound
    );
    assert_eq!(scm.calls(), vec!["is_elevated", "query"]);

    let scm = FakeScm::starting_at(ServiceState::NotInstalled);
    let control = ServiceControl::new(&scm);
    assert_eq!(
        control
            .stop(Duration::from_secs(1))
            .expect_err("stop of a missing service fails"),
        ServiceControlError::NotFound
    );
    assert_eq!(scm.calls(), vec!["is_elevated", "query"]);
}

#[test]
fn query_error_during_start_wait_is_reported() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).scripted([
        ok(ServiceState::Stopped),
        failed(ServiceControlError::Scm("rpc failed".to_owned())),
    ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(Duration::from_secs(1))
        .expect_err("a query error must not be swallowed by the wait");

    assert_eq!(error, ServiceControlError::Scm("rpc failed".to_owned()));
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "start", "query"]);
}

#[test]
fn start_waits_through_multiple_pending_queries() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).scripted([
        ok(ServiceState::Stopped),
        ok(ServiceState::StartPending),
        ok(ServiceState::StartPending),
        ok(ServiceState::Running),
    ]);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(2))
        .expect("start survives several polls");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "start", "query", "query", "query"]
    );
}

#[test]
fn start_fails_fast_when_the_service_falls_back_to_stopped() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).starting_to(ServiceState::Stopped);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(SERVICE_WAIT_TIMEOUT)
        .expect_err("a start that did not take must fail without waiting");

    assert_eq!(
        error,
        ServiceControlError::InvalidState {
            expected: ServiceState::Running,
            actual: ServiceState::Stopped,
        }
    );
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "start", "query"],
        "the controller must not keep polling a stopped service"
    );
}

#[test]
fn start_returns_not_found_when_the_service_disappears() {
    let scm = FakeScm::starting_at(ServiceState::Stopped).scripted([
        ok(ServiceState::Stopped),
        failed(ServiceControlError::NotFound),
    ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(SERVICE_WAIT_TIMEOUT)
        .expect_err("a removed service is not a timeout");

    assert_eq!(error, ServiceControlError::NotFound);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "start", "query"]);
}

#[test]
fn stop_returns_not_found_when_the_service_disappears() {
    let scm = FakeScm::starting_at(ServiceState::Running).scripted([
        ok(ServiceState::Running),
        failed(ServiceControlError::NotFound),
    ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(SERVICE_WAIT_TIMEOUT)
        .expect_err("a removed service is not a timeout");

    assert_eq!(error, ServiceControlError::NotFound);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
}

#[test]
fn start_error_is_reconciled_when_the_service_is_already_running() {
    // The third scripted answer would fail if the controller polled again after
    // the reconciliation query confirmed Running.
    let scm = FakeScm::starting_at(ServiceState::Stopped)
        .failing_start(ServiceControlError::Scm(
            "service is already running".to_owned(),
        ))
        .scripted([
            ok(ServiceState::Stopped),
            ok(ServiceState::Running),
            failed(ServiceControlError::Scm(
                "unexpected extra query".to_owned(),
            )),
        ]);
    let control = ServiceControl::new(&scm);

    let state = control
        .start(Duration::from_secs(1))
        .expect("a lost start race is not an error");

    assert_eq!(state, ServiceState::Running);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "start", "query"],
        "the confirmed state is returned without another query"
    );
}

#[test]
fn stop_error_is_reconciled_when_the_service_is_already_stopped() {
    // The third scripted answer would fail if the controller polled again after
    // the reconciliation query confirmed Stopped.
    let scm = FakeScm::starting_at(ServiceState::Running)
        .failing_stop(ServiceControlError::Scm("service is not active".to_owned()))
        .scripted([
            ok(ServiceState::Running),
            ok(ServiceState::Stopped),
            failed(ServiceControlError::Scm(
                "unexpected extra query".to_owned(),
            )),
        ]);
    let control = ServiceControl::new(&scm);

    let state = control
        .stop(Duration::from_secs(1))
        .expect("a lost stop race is not an error");

    assert_eq!(state, ServiceState::Stopped);
    assert_eq!(
        scm.calls(),
        vec!["is_elevated", "query", "stop", "query"],
        "the confirmed state is returned without another query"
    );
}

#[test]
fn start_error_requery_that_reports_missing_service_is_not_found() {
    let scm = FakeScm::starting_at(ServiceState::Stopped)
        .failing_start(ServiceControlError::Scm("rpc failed".to_owned()))
        .scripted([
            ok(ServiceState::Stopped),
            failed(ServiceControlError::NotFound),
        ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(Duration::from_secs(1))
        .expect_err("a disappeared service is reported as not found");

    assert_eq!(error, ServiceControlError::NotFound);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "start", "query"]);
}

#[test]
fn start_error_is_preserved_when_the_state_does_not_match() {
    let scm = FakeScm::starting_at(ServiceState::Stopped)
        .failing_start(ServiceControlError::Scm("rpc failed".to_owned()))
        .scripted([ok(ServiceState::Stopped), ok(ServiceState::StartPending)]);
    let control = ServiceControl::new(&scm);

    let error = control
        .start(Duration::from_secs(1))
        .expect_err("the original command error must surface");

    assert_eq!(error, ServiceControlError::Scm("rpc failed".to_owned()));
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "start", "query"]);
}

#[test]
fn stop_error_is_preserved_when_the_state_does_not_match() {
    let scm = FakeScm::starting_at(ServiceState::Running)
        .failing_stop(ServiceControlError::Scm("rpc failed".to_owned()))
        .scripted([ok(ServiceState::Running), ok(ServiceState::StopPending)]);
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(Duration::from_secs(1))
        .expect_err("the original command error must surface");

    assert_eq!(error, ServiceControlError::Scm("rpc failed".to_owned()));
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
}

#[test]
fn stop_error_requery_that_reports_missing_service_is_not_found() {
    let scm = FakeScm::starting_at(ServiceState::Running)
        .failing_stop(ServiceControlError::Scm("rpc failed".to_owned()))
        .scripted([
            ok(ServiceState::Running),
            failed(ServiceControlError::NotFound),
        ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(Duration::from_secs(1))
        .expect_err("a disappeared service is reported as not found");

    assert_eq!(error, ServiceControlError::NotFound);
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
}

#[test]
fn stop_error_requery_error_preserves_the_command_error() {
    let scm = FakeScm::starting_at(ServiceState::Running)
        .failing_stop(ServiceControlError::Scm("rpc failed".to_owned()))
        .scripted([
            ok(ServiceState::Running),
            failed(ServiceControlError::Scm("query failed".to_owned())),
        ]);
    let control = ServiceControl::new(&scm);

    let error = control
        .stop(Duration::from_secs(1))
        .expect_err("a failed requery must not mask the command error");

    assert_eq!(error, ServiceControlError::Scm("rpc failed".to_owned()));
    assert_eq!(scm.calls(), vec!["is_elevated", "query", "stop", "query"]);
}

#[test]
fn wait_constants_are_fixed() {
    assert_eq!(SERVICE_WAIT_TIMEOUT, Duration::from_secs(15));
    assert_eq!(SERVICE_POLL_INTERVAL, Duration::from_millis(100));
}
