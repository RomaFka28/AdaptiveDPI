//! Task 16 dry-run production gate: update stays unavailable.
//!
//! These tests prove the shipped command path is still unwired: the CLI reports
//! update_unavailable, the production pin is empty and the IPC transport is
//! never touched, so no update code (mock or real) runs from the CLI.

use std::time::Duration;

use adpi_cli::{parse, run_with_streams_timeout, ExitCode, RunResult, PINNED_RELEASE_PUBLIC_KEY};
use adpi_ipc::proto::ProtocolError;
use adpi_ipc::{IpcTransport, RecvFrame};

/// Transport that fails the test if the update path reaches it.
struct ForbiddenTransport;

impl IpcTransport for ForbiddenTransport {
    fn send_frame(&mut self, _frame: &[u8]) -> Result<(), ProtocolError> {
        panic!("update must not reach the IPC transport");
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        panic!("update must not reach the IPC transport");
    }

    fn close(&mut self) {}
}

fn run_update(args: &[&str]) -> RunResult {
    let cli = parse(std::iter::once("adpi").chain(args.iter().copied())).expect("update arguments");
    run_with_streams_timeout(&cli, &mut ForbiddenTransport, Duration::from_millis(50))
}

#[test]
fn the_production_release_key_is_not_pinned() {
    assert!(
        PINNED_RELEASE_PUBLIC_KEY.is_none(),
        "the production pin must stay empty until the owner supplies a key"
    );
}

#[test]
fn update_check_reports_update_unavailable_in_text_mode() {
    let result = run_update(&["update", "--check"]);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(result.stderr.contains("update_unavailable") || result.stderr.contains("blocked"));
    assert!(result.stderr.contains("no production release public key"));
}

#[test]
fn update_check_reports_update_unavailable_in_json_mode() {
    let result = run_update(&["update", "--check", "--json"]);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(
        result.stderr.contains("\"code\":\"update_unavailable\""),
        "{}",
        result.stderr
    );
    assert!(result.stderr.starts_with('{'), "{}", result.stderr);
}

#[test]
fn update_without_check_is_unavailable_as_well() {
    let text = run_update(&["update"]);
    assert_eq!(text.code, ExitCode::Runtime);
    assert!(text.stderr.contains("update is blocked"), "{}", text.stderr);
    assert!(text.stdout.is_empty());

    let json = run_update(&["update", "--json"]);
    assert_eq!(json.code, ExitCode::Runtime);
    assert!(
        json.stderr.contains("\"code\":\"update_unavailable\""),
        "{}",
        json.stderr
    );
    assert!(json.stdout.is_empty());
}
