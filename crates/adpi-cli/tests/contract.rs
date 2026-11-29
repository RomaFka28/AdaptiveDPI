//! CLI execution and safety-plan contracts.

use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_cli::{
    parse, run_with_output, run_with_transport, ExitCode, ServiceInstallPlan, ServiceUninstallPlan,
};
use adpi_ipc::{
    decode_frame, encode_frame,
    transport::{MemoryTransport, RecvFrame},
    Command, ConfigCommand, IpcTransport, ProtocolError, Request, Response,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir() -> std::path::PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("adpi-cli-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

fn copy_valid_config(dir: &std::path::Path) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    for name in ["service.toml", "domains.toml", "strategies.toml"] {
        fs::copy(source.join(name), dir.join(name)).unwrap();
    }
}

#[test]
fn status_without_service_returns_runtime_error_not_panic() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let cli = parse(["adpi", "status"]).unwrap();
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Runtime);
}

#[test]
fn malformed_config_returns_usage_exit_code_two() {
    let dir = temp_dir();
    fs::write(dir.join("service.toml"), "not valid toml").unwrap();
    fs::write(dir.join("domains.toml"), "version = 1\n").unwrap();
    fs::write(dir.join("strategies.toml"), "version = 1\n").unwrap();
    let cli = parse(["adpi", "config", "validate", dir.to_str().unwrap()]).unwrap();
    assert_eq!(
        run_with_transport(&cli, &mut MemoryTransport::pair().0),
        ExitCode::Usage
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn valid_config_validate_returns_ok_without_ipc() {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let cli = parse(["adpi", "config", "validate", dir.to_str().unwrap()]).unwrap();
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Ok);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn install_and_uninstall_plans_do_not_touch_foreign_components() {
    let install = ServiceInstallPlan;
    assert_eq!(install.service_name(), "AdaptiveDPI");
    assert!(install.demand_start());
    assert!(!install.installs_windivert());

    let uninstall = ServiceUninstallPlan;
    assert_eq!(uninstall.service_name(), "AdaptiveDPI");
    assert!(!uninstall.removes_windivert());
    assert!(!uninstall.removes_zapret());
    assert!(!uninstall.removes_routes());
    assert!(!uninstall.removes_dns());
}

struct AutoReplyTransport {
    requests: Vec<Request>,
    replies: VecDeque<Vec<u8>>,
}

impl AutoReplyTransport {
    fn new() -> Self {
        Self {
            requests: Vec::new(),
            replies: VecDeque::new(),
        }
    }
}

impl IpcTransport for AutoReplyTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        let request =
            Request::from_json(std::str::from_utf8(decode_frame(frame).unwrap()).unwrap()).unwrap();
        let response = Response::success(request.request_id, serde_json::json!({"ok": true}));
        self.requests.push(request);
        self.replies
            .push_back(encode_frame(response.to_json().unwrap().as_bytes()).unwrap());
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        Ok(self
            .replies
            .pop_front()
            .map_or(RecvFrame::WouldBlock, RecvFrame::Frame))
    }

    fn close(&mut self) {}
}

#[test]
fn status_round_trip_returns_ok_and_json_output() {
    let cli = parse(["adpi", "status", "--json"]).unwrap();
    let mut transport = AutoReplyTransport::new();
    let (code, output) = run_with_output(&cli, &mut transport);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(transport.requests.len(), 1);
    assert_eq!(transport.requests[0].command, Command::Status);
    assert!(serde_json::from_str::<serde_json::Value>(&output).is_ok());
}

#[test]
fn config_apply_sends_the_validated_path() {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let cli = parse(["adpi", "config", "apply", dir.to_str().unwrap()]).unwrap();
    let mut transport = AutoReplyTransport::new();
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Ok);
    assert_eq!(transport.requests.len(), 1);
    match &transport.requests[0].command {
        Command::Config(ConfigCommand::Apply(path)) => {
            assert_eq!(
                path,
                &std::fs::canonicalize(&dir).unwrap().to_string_lossy()
            )
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn install_and_uninstall_do_not_report_false_success() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    assert_eq!(
        run_with_transport(&parse(["adpi", "install"]).unwrap(), &mut transport),
        ExitCode::Runtime
    );
    assert_eq!(
        run_with_transport(&parse(["adpi", "uninstall"]).unwrap(), &mut transport),
        ExitCode::Runtime
    );
}

#[test]
fn config_apply_sends_a_canonical_path() {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let noncanonical = dir.join(".").join("..").join(dir.file_name().unwrap());
    let cli = parse(["adpi", "config", "apply", noncanonical.to_str().unwrap()]).unwrap();
    let mut transport = AutoReplyTransport::new();
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Ok);
    match &transport.requests[0].command {
        Command::Config(ConfigCommand::Apply(path)) => {
            assert_eq!(
                path,
                &std::fs::canonicalize(&dir).unwrap().to_string_lossy()
            )
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let _ = fs::remove_dir_all(dir);
}
