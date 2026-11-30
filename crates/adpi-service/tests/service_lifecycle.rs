//! Contract tests for the Windows service lifecycle wrapper and the state
//! machine behind it. No SCM call is made here: the reporter and lifecycle are
//! fakes, so this test file runs on an ordinary developer account.

#![cfg(windows)]

use adpi_service::{FakeControl, ServiceHost};
use adpi_win::service::{
    registration, ControlEvent, Lifecycle, LifecycleDriver, RuntimeState, RuntimeStatus,
    ServiceRunError, StartType, StatusReporter,
};

#[derive(Default)]
struct RecordingReporter {
    statuses: Vec<RuntimeStatus>,
    fail_running: bool,
}

impl StatusReporter for RecordingReporter {
    fn report(&mut self, status: RuntimeStatus) -> Result<(), String> {
        if self.fail_running && status.state == RuntimeState::Running {
            return Err("simulated Running status failure".to_owned());
        }
        self.statuses.push(status);
        Ok(())
    }
}

#[derive(Default)]
struct RecordingLifecycle {
    calls: Vec<&'static str>,
    fail_start: bool,
    fail_stop: bool,
    shutdown_requested: bool,
    running_calls: usize,
    terminal_stop_code: Option<u32>,
}

impl Lifecycle for RecordingLifecycle {
    fn start(&mut self) -> Result<(), String> {
        self.calls.push("start");
        if self.fail_start {
            Err("simulated start failure".to_owned())
        } else {
            Ok(())
        }
    }

    fn stop(&mut self) -> Result<(), String> {
        self.calls.push("stop");
        if self.fail_stop {
            Err("simulated stop failure".to_owned())
        } else {
            Ok(())
        }
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.calls.push("shutdown");
        Ok(())
    }

    fn pause(&mut self) -> Result<(), String> {
        self.calls.push("pause");
        Ok(())
    }

    fn resume(&mut self) -> Result<(), String> {
        self.calls.push("resume");
        Ok(())
    }

    fn running(&mut self) {
        self.running_calls += 1;
    }

    fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    fn terminal_stop_code(&self) -> Option<u32> {
        self.terminal_stop_code
    }
}

fn states(reporter: &RecordingReporter) -> Vec<RuntimeState> {
    reporter
        .statuses
        .iter()
        .map(|status| status.state)
        .collect()
}

#[test]
fn registration_is_demand_start_without_autostart() {
    let registration = registration();
    assert_eq!(registration.name, "AdaptiveDPI");
    assert_eq!(registration.start_type, StartType::Demand);
    assert!(
        !registration.auto_start,
        "autostart is forbidden by the spec"
    );
    assert!(
        !registration.installs_driver,
        "service never installs WinDivert"
    );
    assert_eq!(StartType::Demand.raw(), 3, "SERVICE_DEMAND_START");
}

#[test]
fn duplicate_start_is_a_noop_in_the_scm_wrapper() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());

    driver.begin().expect("first start");
    driver.begin().expect("duplicate start");

    assert_eq!(driver.lifecycle().calls, vec!["start"]);
    assert_eq!(driver.state(), RuntimeState::Running);
    assert_eq!(
        states(driver.reporter()),
        vec![RuntimeState::StartPending, RuntimeState::Running]
    );
    assert!(driver.reporter().statuses[1].controls_accepted.stop);
    assert!(driver.reporter().statuses[1].controls_accepted.shutdown);
}

#[test]
fn stop_is_accepted_and_reports_stopped() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
    driver.begin().unwrap();

    driver.handle(ControlEvent::Stop).unwrap();

    assert_eq!(driver.lifecycle().calls, vec!["start", "stop"]);
    assert_eq!(driver.state(), RuntimeState::Stopped);
    assert_eq!(
        states(driver.reporter()),
        vec![
            RuntimeState::StartPending,
            RuntimeState::Running,
            RuntimeState::StopPending,
            RuntimeState::Stopped
        ]
    );
}

#[test]
fn shutdown_is_accepted_and_terminal() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
    driver.begin().unwrap();

    driver.handle(ControlEvent::Shutdown).unwrap();

    assert_eq!(driver.lifecycle().calls, vec!["start", "shutdown"]);
    assert_eq!(driver.state(), RuntimeState::Stopped);
    assert_eq!(
        driver.reporter().statuses.last().unwrap().state,
        RuntimeState::Stopped
    );
}

#[test]
fn pause_and_continue_are_reported() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
    driver.begin().unwrap();

    driver.handle(ControlEvent::Pause).unwrap();
    assert_eq!(driver.state(), RuntimeState::Paused);
    driver.handle(ControlEvent::Continue).unwrap();
    assert_eq!(driver.state(), RuntimeState::Running);

    assert_eq!(driver.lifecycle().calls, vec!["start", "pause", "resume"]);
    assert_eq!(
        states(driver.reporter()),
        vec![
            RuntimeState::StartPending,
            RuntimeState::Running,
            RuntimeState::PausePending,
            RuntimeState::Paused,
            RuntimeState::ContinuePending,
            RuntimeState::Running
        ]
    );
}

#[test]
fn interrogate_reports_running_without_calling_the_lifecycle() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
    driver.begin().unwrap();

    driver.handle(ControlEvent::Interrogate).unwrap();

    assert_eq!(driver.lifecycle().calls, vec!["start"]);
    assert_eq!(driver.reporter().statuses.len(), 3);
    assert_eq!(
        driver.reporter().statuses.last().unwrap().state,
        RuntimeState::Running
    );
}

#[test]
fn start_failure_reports_stopped_and_surfaces_the_error() {
    let lifecycle = RecordingLifecycle {
        fail_start: true,
        ..RecordingLifecycle::default()
    };
    let mut driver = LifecycleDriver::new(RecordingReporter::default(), lifecycle);

    let error = driver.begin().expect_err("start failure is propagated");

    assert_eq!(driver.state(), RuntimeState::Stopped);
    assert_eq!(
        driver.reporter().statuses.last().unwrap().state,
        RuntimeState::Stopped
    );
    assert!(!error.to_string().is_empty());
}

#[test]
fn shutdown_requested_is_exposed_to_the_service_loop() {
    let lifecycle = RecordingLifecycle {
        shutdown_requested: true,
        ..RecordingLifecycle::default()
    };
    let driver = LifecycleDriver::new(RecordingReporter::default(), lifecycle);

    assert!(driver.shutdown_requested());
}

#[test]
fn running_hook_fires_only_after_the_running_status_is_published() {
    let mut driver =
        LifecycleDriver::new(RecordingReporter::default(), RecordingLifecycle::default());
    driver.begin().expect("start succeeds");
    assert_eq!(driver.lifecycle().running_calls, 1);

    let reporter = RecordingReporter {
        fail_running: true,
        ..RecordingReporter::default()
    };
    let mut driver = LifecycleDriver::new(reporter, RecordingLifecycle::default());
    let error = driver.begin().expect_err("Running publication fails");
    assert!(matches!(error, ServiceRunError::Status(_)));
    assert_eq!(
        driver.lifecycle().running_calls,
        0,
        "started must not be confirmed when SCM never received Running"
    );
}

#[test]
fn terminal_stop_failure_reports_stopped_nonzero() {
    let lifecycle = RecordingLifecycle {
        fail_stop: true,
        terminal_stop_code: Some(1),
        ..RecordingLifecycle::default()
    };
    let mut driver = LifecycleDriver::new(RecordingReporter::default(), lifecycle);
    driver.begin().expect("start");

    let error = driver
        .handle(ControlEvent::Stop)
        .expect_err("terminal stop failure is propagated");
    assert!(matches!(error, ServiceRunError::Lifecycle(_)));
    assert_eq!(driver.state(), RuntimeState::Stopped);
    let last = driver
        .reporter()
        .statuses
        .last()
        .expect("stopped status is published");
    assert_eq!(last.state, RuntimeState::Stopped);
    assert_eq!(last.exit_code, 1);
}

#[test]
fn recoverable_stop_failure_still_reverts_to_running() {
    let lifecycle = RecordingLifecycle {
        fail_stop: true,
        ..RecordingLifecycle::default()
    };
    let mut driver = LifecycleDriver::new(RecordingReporter::default(), lifecycle);
    driver.begin().expect("start");

    let _ = driver.handle(ControlEvent::Stop).expect_err("stop fails");
    assert_eq!(driver.state(), RuntimeState::Running);
    assert_eq!(
        driver
            .reporter()
            .statuses
            .last()
            .expect("current status")
            .state,
        RuntimeState::Running
    );
}

#[test]
fn running_publication_failure_cleans_up_and_preserves_the_error() {
    let reporter = RecordingReporter {
        fail_running: true,
        ..RecordingReporter::default()
    };
    let mut driver = LifecycleDriver::new(reporter, RecordingLifecycle::default());

    let error = driver
        .begin()
        .expect_err("Running publication failure must propagate");
    assert!(matches!(error, ServiceRunError::Status(_)));
    assert_eq!(
        driver.lifecycle().calls,
        vec!["start", "stop"],
        "started resources must be cleaned up after a Running publish failure"
    );
    assert_eq!(driver.state(), RuntimeState::Stopped);
    let last = driver
        .reporter()
        .statuses
        .last()
        .expect("best-effort Stopped status");
    assert_eq!(last.state, RuntimeState::Stopped);
    assert_ne!(last.exit_code, 0);
}

#[test]
fn wrapper_drives_the_existing_service_host() {
    let mut driver = LifecycleDriver::new(
        RecordingReporter::default(),
        ServiceHost::new(FakeControl::new()),
    );

    driver.begin().unwrap();
    driver.handle(ControlEvent::Pause).unwrap();
    driver.handle(ControlEvent::Stop).unwrap();

    assert_eq!(driver.lifecycle().control().calls(), vec!["start", "stop"]);
}
