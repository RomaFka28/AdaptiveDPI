//! CLI execution and safety-plan contracts.

use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_cli::{
    parse, run_with_output, run_with_transport, Cli, CliCommand, ExitCode, ServiceInstallPlan,
    ServiceUninstallPlan,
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

fn expected_wire_path(path: &std::path::Path) -> String {
    let text = path.as_os_str().to_str().unwrap();
    #[cfg(windows)]
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    text.to_owned()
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
fn missing_config_directory_is_reported_with_its_path() {
    let missing = temp_dir().join("missing");
    let cli = parse(["adpi", "config", "validate", missing.to_str().unwrap()]).unwrap();
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let (code, output) = run_with_output(&cli, &mut transport);
    assert_eq!(code, ExitCode::Usage);
    assert!(output.contains(missing.to_str().unwrap()));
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

struct WouldBlockOnceTransport {
    calls: usize,
}

impl IpcTransport for WouldBlockOnceTransport {
    fn send_frame(&mut self, _frame: &[u8]) -> Result<(), ProtocolError> {
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        self.calls += 1;
        if self.calls == 1 {
            return Ok(RecvFrame::WouldBlock);
        }
        let response = Response::success(1, serde_json::json!({"ok": true}));
        Ok(RecvFrame::Frame(
            encode_frame(response.to_json().unwrap().as_bytes()).unwrap(),
        ))
    }

    fn close(&mut self) {}
}

#[test]
fn would_block_is_retried_until_a_response_arrives() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = WouldBlockOnceTransport { calls: 0 };
    let (code, output) = run_with_output(&cli, &mut transport);
    assert_eq!(code, ExitCode::Ok);
    assert!(output.contains("ok"));
    assert_eq!(transport.calls, 2);
}

#[test]
fn config_apply_to_request_cannot_bypass_local_validation() {
    let cli = parse(["adpi", "config", "apply", "C:\\definitely-missing"]).unwrap();
    assert!(cli.to_request().is_err());
}

#[test]
fn json_errors_remain_machine_readable() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let cli = parse(["adpi", "status", "--json"]).unwrap();
    let (code, output) = run_with_output(&cli, &mut transport);
    assert_eq!(code, ExitCode::Runtime);
    let value: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(value["status"], "error");
    assert!(value["message"].as_str().unwrap().contains("IPC"));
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
                &expected_wire_path(&std::fs::canonicalize(&dir).unwrap())
            );
            #[cfg(windows)]
            assert!(
                !path.starts_with(r"\\?\"),
                "wire paths must not be verbatim: {path}"
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn install_and_uninstall_do_not_report_false_success() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let (install_code, install_output) =
        run_with_output(&parse(["adpi", "install"]).unwrap(), &mut transport);
    assert_eq!(install_code, ExitCode::Runtime);
    assert_eq!(install_output, ServiceInstallPlan.render());
    let (uninstall_code, uninstall_output) =
        run_with_output(&parse(["adpi", "uninstall"]).unwrap(), &mut transport);
    assert_eq!(uninstall_code, ExitCode::Runtime);
    assert_eq!(uninstall_output, ServiceUninstallPlan.render());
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
                &expected_wire_path(&std::fs::canonicalize(&dir).unwrap())
            );
            #[cfg(windows)]
            assert!(
                !path.starts_with(r"\\?\"),
                "wire paths must not be verbatim: {path}"
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn doctor_without_service_returns_runtime_error_and_keeps_the_ipc_command() {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    let cli = parse(["adpi", "doctor"]).unwrap();

    assert!(!cli.local);
    assert_eq!(run_with_transport(&cli, &mut transport), ExitCode::Runtime);
}

#[test]
fn local_doctor_does_not_use_the_ipc_transport() {
    let cli = parse(["adpi", "doctor", "--local"]).unwrap();
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();

    let (_, output) = run_with_output(&cli, &mut transport);

    assert!(output.contains("AdaptiveDPI doctor"), "{output}");
    assert!(!output.contains("IPC transport is closed"), "{output}");
}

#[test]
fn library_rejects_local_for_non_doctor_commands() {
    let cli = Cli {
        command: CliCommand::Status,
        json: false,
        local: true,
    };
    let (mut transport, _server) = MemoryTransport::pair();

    let (code, output) = run_with_output(&cli, &mut transport);

    assert_eq!(code, ExitCode::Usage);
    assert!(output.contains("doctor"), "{output}");
}

#[test]
fn local_doctor_json_is_stdout_only_and_has_a_single_trailing_newline() {
    let exe = env!("CARGO_BIN_EXE_adpi-cli");
    let output = std::process::Command::new(exe)
        .args(["doctor", "--local", "--json"])
        .output()
        .expect("run adpi-cli");

    assert!(
        output.status.code().is_some(),
        "binary must exit with a code"
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(stdout.starts_with('{'), "{stdout}");
    assert!(stdout.ends_with('\n'), "{stdout:?}");
    assert!(
        !stdout.ends_with("\n\n"),
        "duplicate blank line: {stdout:?}"
    );

    let report: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("stdout is a JSON report");
    assert!(report.get("verdict").is_some(), "{report}");
    assert!(report.get("fail_open").is_some(), "{report}");
}

#[test]
fn local_doctor_text_has_no_duplicate_blank_line() {
    let exe = env!("CARGO_BIN_EXE_adpi-cli");
    let output = std::process::Command::new(exe)
        .args(["doctor", "--local"])
        .output()
        .expect("run adpi-cli");

    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(stdout.contains("AdaptiveDPI doctor"), "{stdout}");
    assert!(stdout.ends_with('\n'), "{stdout:?}");
    assert!(
        !stdout.ends_with("\n\n"),
        "duplicate blank line: {stdout:?}"
    );
}
