//! Contract tests for the pure SCM port and the service controller.
//!
//! The fake backend records every call. The controller must check elevation
//! before it touches the SCM, must not re-issue a start/stop that is already
//! satisfied, and must report the observed state when a wait times out instead
//! of claiming success.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use adpi_win::service_manager::{
    Scm, ServiceControl, ServiceControlError, ServiceState, SERVICE_POLL_INTERVAL,
    SERVICE_WAIT_TIMEOUT,
};

#[derive(Debug)]
struct FakeScm {
    elevated: bool,
    state: Mutex<ServiceState>,
    calls: Mutex<Vec<&'static str>>,
    on_start: Option<ServiceState>,
    on_stop: Option<ServiceState>,
    query_error: Option<ServiceControlError>,
}

impl Default for FakeScm {
    fn default() -> Self {
        Self {
            elevated: false,
            state: Mutex::new(ServiceState::Stopped),
            calls: Mutex::new(Vec::new()),
            on_start: None,
            on_stop: None,
            query_error: None,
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

    fn failing_query(self, error: ServiceControlError) -> Self {
        Self {
            query_error: Some(error),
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
        if let Some(error) = &self.query_error {
            return Err(error.clone());
        }
        Ok(*self.state.lock().expect("service state"))
    }

    fn create(&self, _executable_path: &Path) -> Result<(), ServiceControlError> {
        self.record("create");
        Ok(())
    }

    fn start(&self) -> Result<(), ServiceControlError> {
        self.record("start");
        if let Some(state) = self.on_start {
            *self.state.lock().expect("service state") = state;
        }
        Ok(())
    }

    fn stop(&self) -> Result<(), ServiceControlError> {
        self.record("stop");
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
    let missing = FakeScm::default().failing_query(ServiceControlError::NotFound);
    let control = ServiceControl::new(&missing);
    assert_eq!(
        control.status().expect("missing service is a state"),
        ServiceState::NotInstalled
    );

    let broken =
        FakeScm::default().failing_query(ServiceControlError::Scm("access denied".to_owned()));
    let control = ServiceControl::new(&broken);
    assert_eq!(
        control.status().expect_err("other SCM errors surface"),
        ServiceControlError::Scm("access denied".to_owned())
    );
}

#[test]
fn wait_constants_are_fixed() {
    assert_eq!(SERVICE_WAIT_TIMEOUT, Duration::from_secs(15));
    assert_eq!(SERVICE_POLL_INTERVAL, Duration::from_millis(100));
}
