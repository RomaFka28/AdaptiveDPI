//! Тесты pure service state machine.

use adpi_service::{FakeControl, ServiceError, ServiceHost, ServiceState};

#[test]
fn duplicate_start_is_a_noop() {
    let control = FakeControl::new();
    let mut host = ServiceHost::new(control);
    host.start().unwrap();
    host.start().unwrap();
    assert_eq!(host.state(), ServiceState::Running);
    assert_eq!(host.control().calls(), vec!["start"]);
}

#[test]
fn stop_and_restart_follow_scm_order() {
    let mut host = ServiceHost::new(FakeControl::new());
    host.start().unwrap();
    host.stop().unwrap();
    assert_eq!(host.state(), ServiceState::Stopped);
    host.start().unwrap();
    assert_eq!(host.control().calls(), vec!["start", "stop", "start"]);
}

#[test]
fn shutdown_is_terminal() {
    let mut host = ServiceHost::new(FakeControl::new());
    host.start().unwrap();
    host.shutdown().unwrap();
    assert_eq!(host.state(), ServiceState::Stopped);
    assert!(matches!(host.start(), Err(ServiceError::Terminal)));
    assert_eq!(host.control().calls(), vec!["start", "shutdown"]);
}

#[test]
fn pause_and_resume_require_running_service() {
    let mut host = ServiceHost::new(FakeControl::new());
    assert!(matches!(host.pause(), Err(ServiceError::NotRunning)));
    host.start().unwrap();
    host.pause().unwrap();
    assert_eq!(host.state(), ServiceState::Paused);
    host.resume().unwrap();
    assert_eq!(host.state(), ServiceState::Running);
}

#[test]
fn control_failure_does_not_change_state() {
    let mut control = FakeControl::new();
    control.fail_next("start");
    let mut host = ServiceHost::new(control);
    assert!(host.start().is_err());
    assert_eq!(host.state(), ServiceState::Stopped);
}

#[test]
fn failed_stop_restores_paused_state() {
    let mut control = FakeControl::new();
    control.fail_next("stop");
    let mut host = ServiceHost::new(control);
    host.start().unwrap();
    host.pause().unwrap();
    assert!(host.stop().is_err());
    assert_eq!(host.state(), ServiceState::Paused);
}

#[test]
fn failed_shutdown_restores_running_and_can_retry() {
    let mut control = FakeControl::new();
    control.fail_next("shutdown");
    let mut host = ServiceHost::new(control);
    host.start().unwrap();
    assert!(host.shutdown().is_err());
    assert_eq!(host.state(), ServiceState::Running);
    host.shutdown().unwrap();
    assert_eq!(host.state(), ServiceState::Stopped);
    assert_eq!(
        host.control().calls(),
        vec!["start", "shutdown", "shutdown"]
    );
    assert!(matches!(host.start(), Err(ServiceError::Terminal)));
}

#[test]
fn failed_shutdown_from_stopped_can_retry() {
    let mut control = FakeControl::new();
    control.fail_next("shutdown");
    let mut host = ServiceHost::new(control);
    assert!(host.shutdown().is_err());
    assert_eq!(host.state(), ServiceState::Stopped);
    host.shutdown().unwrap();
    assert_eq!(host.control().calls(), vec!["shutdown", "shutdown"]);
}
