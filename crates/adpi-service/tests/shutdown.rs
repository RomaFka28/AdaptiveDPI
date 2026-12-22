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

#[test]
fn request_wakes_all_waiters_even_if_requested_before_wait() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const WAITERS: usize = 8;
    let signal = ShutdownSignal::new();
    let barrier = Arc::new(Barrier::new(WAITERS + 1));
    let waiters: Vec<_> = (0..WAITERS)
        .map(|_| {
            let signal = signal.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                signal.wait_timeout(Duration::from_secs(5))
            })
        })
        .collect();

    barrier.wait();
    assert!(signal.request());
    assert!(!signal.request());
    for waiter in waiters {
        assert!(waiter.join().expect("waiter did not panic"));
    }
}
