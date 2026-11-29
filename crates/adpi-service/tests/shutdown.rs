//! Contract tests for the cooperative shutdown signal.

use std::time::Duration;

use adpi_service::ShutdownSignal;

#[test]
fn request_is_visible_and_idempotent() {
    let signal = ShutdownSignal::new();
    assert!(!signal.is_requested());
    assert!(signal.request(), "first request wins");
    assert!(!signal.request(), "second request is a no-op");
    assert!(signal.is_requested());
}

#[test]
fn clone_shares_the_same_signal() {
    let signal = ShutdownSignal::new();
    let clone = signal.clone();
    clone.request();
    assert!(signal.is_requested());
}

#[test]
fn wait_timeout_reports_pending_and_signalled_states() {
    let signal = ShutdownSignal::new();
    assert!(!signal.wait_timeout(Duration::from_millis(5)));

    signal.request();
    assert!(signal.wait_timeout(Duration::from_millis(5)));
}
