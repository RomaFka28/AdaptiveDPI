//! Production update dispatch gate.
//!
//! The command validates its inputs before any I/O: without an install root it
//! reports a usage error, and the IPC transport and the network are never
//! touched. The release key is pinned, so the trust anchor is built from the
//! owner-supplied key instead of failing closed for lack of one.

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
fn the_production_release_key_is_pinned() {
    let pinned = PINNED_RELEASE_PUBLIC_KEY.expect("the owner key is pinned");
    assert_eq!(pinned.len(), 130, "an uncompressed P-256 point is 65 bytes");
    assert!(pinned.starts_with("04"), "the point must be uncompressed");
}

#[test]
fn update_check_requires_an_install_root() {
    let result = run_update(&["update", "--check"]);

    assert_eq!(result.code, ExitCode::Usage);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(
        result.stderr.contains("ADPI_INSTALL_ROOT"),
        "{}",
        result.stderr
    );
}

#[test]
fn update_check_reports_the_usage_error_in_json_mode() {
    let result = run_update(&["update", "--check", "--json"]);

    assert_eq!(result.code, ExitCode::Usage);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(
        result.stderr.contains("\"code\":\"usage\""),
        "{}",
        result.stderr
    );
    assert!(result.stderr.starts_with('{'), "{}", result.stderr);
}

#[test]
fn update_without_check_also_requires_an_install_root() {
    let text = run_update(&["update"]);
    assert_eq!(text.code, ExitCode::Usage);
    assert!(text.stderr.contains("ADPI_INSTALL_ROOT"), "{}", text.stderr);
    assert!(text.stdout.is_empty());

    let json = run_update(&["update", "--json"]);
    assert_eq!(json.code, ExitCode::Usage);
    assert!(
        json.stderr.contains("\"code\":\"usage\""),
        "{}",
        json.stderr
    );
    assert!(json.stdout.is_empty());
}
