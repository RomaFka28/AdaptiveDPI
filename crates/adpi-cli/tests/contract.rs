//! CLI execution and safety-plan contracts.

use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use adpi_cli::{
    parse, platform_unavailable, run_service_command, run_with_output, run_with_streams,
    run_with_streams_timeout, run_with_transport, Cli, CliCommand, ExitCode, InstallOptions,
    InstallReport, ScmState, ServiceCommandRunner, ServiceControlError, ServiceInstallPlan,
    ServiceUninstallPlan, UninstallReport, IPC_RESPONSE_TIMEOUT,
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
    assert!(install.installs_windivert());
    assert!(!install.installs_windivert_by_default());
    assert!(!install.render().contains("not implemented"));
    assert!(install.render().contains("portable package"));

    let uninstall = ServiceUninstallPlan;
    assert_eq!(uninstall.service_name(), "AdaptiveDPI");
    assert!(uninstall.removes_windivert());
    assert!(!uninstall.removes_foreign_windivert());
    assert!(!uninstall.removes_zapret());
    assert!(!uninstall.removes_routes());
    assert!(!uninstall.removes_dns());
    assert!(!uninstall.render().contains("not implemented"));
    assert!(uninstall
        .render()
        .contains("recorded AdaptiveDPI installation"));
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
    let missing = parse(["adpi", "config", "apply", "C:\\definitely-missing"]).unwrap();
    let error = missing
        .to_request()
        .expect_err("a path must never become an IPC request");
    assert!(error.to_string().contains("local validation"), "{error}");

    // Control: even an existing, valid directory is validated by the CLI and
    // executed through the normal path instead of being mapped straight to IPC.
    let dir = temp_dir();
    copy_valid_config(&dir);
    let valid = parse(["adpi", "config", "apply", dir.to_str().unwrap()]).unwrap();
    assert!(
        valid.to_request().is_err(),
        "a valid directory still cannot skip CLI validation"
    );
    let mut transport = AutoReplyTransport::new();
    assert_eq!(run_with_transport(&valid, &mut transport), ExitCode::Ok);
    assert_eq!(transport.requests.len(), 1);
    let _ = fs::remove_dir_all(dir);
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
fn a_platform_without_named_pipes_keeps_json_errors_machine_readable() {
    // This is the exact RunResult that main.rs returns off Windows; the arm
    // itself is compiled out here, so the helper carries the contract.
    let text = platform_unavailable(false);
    assert_eq!(text.code, ExitCode::Runtime);
    assert!(text.stdout.is_empty(), "{}", text.stdout);
    assert_eq!(text.stderr, adpi_cli::NAMED_PIPE_UNAVAILABLE);
    assert!(!text.stderr.starts_with('{'), "{}", text.stderr);

    let json = platform_unavailable(true);
    assert_eq!(json.code, ExitCode::Runtime);
    assert!(json.stdout.is_empty(), "{}", json.stdout);
    let value: serde_json::Value =
        serde_json::from_str(json.stderr.trim_end()).expect("stderr is one JSON error");
    assert_eq!(value["status"], "error");
    assert_eq!(value["code"], "ipc_unavailable");
    assert!(value["message"].as_str().unwrap().contains("Windows"));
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
fn config_preview_and_checked_apply_share_the_validated_path() {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let path = dir.to_str().unwrap();
    let wire = expected_wire_path(&std::fs::canonicalize(&dir).unwrap());
    let mut transport = AutoReplyTransport::new();

    let preview = parse(["adpi", "config", "preview", path]).unwrap();
    assert_eq!(run_with_transport(&preview, &mut transport), ExitCode::Ok);
    assert_eq!(
        transport.requests[0].command,
        Command::Config(ConfigCommand::Preview(wire.clone()))
    );

    let apply = parse(["adpi", "config", "apply", path, "--expected-version", "4"]).unwrap();
    assert_eq!(run_with_transport(&apply, &mut transport), ExitCode::Ok);
    assert_eq!(
        transport.requests[1].command,
        Command::Config(ConfigCommand::ApplyChecked {
            path: wire,
            expected_version: 4,
        })
    );
    assert!(parse(["adpi", "config", "apply", path, "--expected-version", "-1"]).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn local_service_commands_have_no_ipc_request() {
    for args in [
        vec!["adpi", "install"],
        vec!["adpi", "start"],
        vec!["adpi", "stop"],
        vec!["adpi", "uninstall"],
    ] {
        let cli = parse(args).expect("service command parses");
        let error = cli
            .to_request()
            .expect_err("a local service command must not become an IPC request");
        assert!(error.to_string().contains("no IPC request"), "{error}");
    }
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
fn doctor_json_distinguishes_closed_from_transport_failure() {
    struct DeniedTransport;
    impl IpcTransport for DeniedTransport {
        fn send_frame(&mut self, _: &[u8]) -> Result<(), ProtocolError> {
            Err(ProtocolError::Transport {
                class: "acl",
                message: "access denied".to_owned(),
            })
        }
        fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
            panic!("a failed send must not receive")
        }
        fn close(&mut self) {}
    }
    let cli = parse(["adpi", "doctor", "--json"]).unwrap();
    let mut closed = closed_transport();
    let closed = run_with_streams(&cli, &mut closed);
    let denied = run_with_streams(&cli, &mut DeniedTransport);
    for (result, code) in [(closed, "transport_closed"), (denied, "transport")] {
        assert_eq!(result.code, ExitCode::Runtime);
        assert!(result.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_str(&result.stderr).unwrap();
        assert_eq!(error["status"], "error");
        assert_eq!(error["code"], code);
    }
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
fn setup_capabilities_reports_only_the_supported_calibration_contract() {
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_adpi-cli"))
            .args(args)
            .output()
            .expect("run adpi-cli")
    };
    let output = run(&["--setup-capabilities"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"calibration-result-v1\n");
    assert!(output.stderr.is_empty());
    assert!(!run(&["--setup-capabilities", "extra"]).status.success());
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stdout).contains("--setup-capabilities"));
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
fn healthy_doctor_report() -> serde_json::Value {
    serde_json::json!({
        "service": {"state": "running"},
        "driver": {"state": "ready", "major": 2, "minor": 2},
        "config": {"state": "valid"},
        "conflicts": {
            "checked": true,
            "zapret_service": null,
            "standalone_winws": null,
            "windivert_service": null
        },
        "fail_open": {"state": "ready", "queue_capacity": 4096}
    })
}

fn failed_doctor_report() -> serde_json::Value {
    serde_json::json!({
        "service": {"state": "running"},
        "driver": {"state": "missing"},
        "config": {"state": "valid"},
        "conflicts": {
            "checked": true,
            "zapret_service": null,
            "standalone_winws": null,
            "windivert_service": null
        },
        "fail_open": {"state": "adapter_not_running"}
    })
}

/// Ответ, который отдаёт ServiceApp::doctor до Task 13: это не DoctorReport.
fn not_loaded_doctor_response() -> serde_json::Value {
    serde_json::json!({
        "service": {
            "service": "AdaptiveDPI",
            "version": "0.1.0",
            "state": "running",
            "paused": false,
            "uptime_secs": 1,
            "domains": 0,
            "ipc_requests": 0,
            "windivert": "not_loaded"
        },
        "driver": {
            "status": "not_loaded",
            "reason": "the service binary does not load a driver in this build"
        },
        "ipc": {
            "pipe": null,
            "acl": "owner_sid+administrators",
            "requests": 0
        },
        "config": {"status": "not_validated"},
        "conflicts": {"checked": false, "reason": "conflict probes are Task 13"}
    })
}

struct FixedReplyTransport {
    replies: VecDeque<Vec<u8>>,
}

impl FixedReplyTransport {
    fn success(value: serde_json::Value) -> Self {
        Self {
            replies: VecDeque::from([reply_bytes(Ok(value))]),
        }
    }

    fn error(code: &str, message: &str) -> Self {
        Self {
            replies: VecDeque::from([reply_bytes(Err((code, message)))]),
        }
    }
}

fn reply_bytes(result: Result<serde_json::Value, (&str, &str)>) -> Vec<u8> {
    let response = match result {
        Ok(value) => Response::success(1, value),
        Err((code, message)) => Response::error(1, code, message),
    };
    encode_frame(response.to_json().unwrap().as_bytes()).unwrap()
}

impl IpcTransport for FixedReplyTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ProtocolError> {
        let request =
            Request::from_json(std::str::from_utf8(decode_frame(frame).unwrap()).unwrap()).unwrap();
        assert_eq!(request.request_id, 1, "the CLI always sends request id 1");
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

struct SlowTransport {
    delay: Duration,
}

impl IpcTransport for SlowTransport {
    fn send_frame(&mut self, _frame: &[u8]) -> Result<(), ProtocolError> {
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, ProtocolError> {
        std::thread::sleep(self.delay);
        Ok(RecvFrame::WouldBlock)
    }

    fn close(&mut self) {}
}

fn closed_transport() -> MemoryTransport {
    let (mut transport, _server) = MemoryTransport::pair();
    transport.close();
    transport
}

#[test]
fn cli_response_budget_exceeds_the_worst_case_server_response_time() {
    let worst_case = adpi_win::service::CONTROL_TIMEOUT
        .saturating_add(adpi_win::ipc_server::SERVER_WRITE_TIMEOUT);

    assert_eq!(
        adpi_win::ipc_server::MAX_SERVER_RESPONSE_TIME,
        worst_case,
        "the shared constant must keep the control and write phases together"
    );
    assert!(
        IPC_RESPONSE_TIMEOUT > worst_case,
        "CLI budget {IPC_RESPONSE_TIMEOUT:?} must exceed the server worst case {worst_case:?}"
    );
    assert!(
        IPC_RESPONSE_TIMEOUT >= worst_case + Duration::from_secs(1),
        "a strictly greater budget needs an explicit margin"
    );
}

#[test]
fn ipc_doctor_renders_text_and_computes_a_healthy_exit_code() {
    let cli = parse(["adpi", "doctor"]).unwrap();
    let mut transport = FixedReplyTransport::success(healthy_doctor_report());

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        result.stdout.contains("AdaptiveDPI doctor"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("verdict: healthy"),
        "{}",
        result.stdout
    );
    assert!(result.stderr.is_empty(), "{}", result.stderr);
}

#[test]
fn ipc_doctor_reports_a_failed_verdict_on_stdout_with_exit_one() {
    let cli = parse(["adpi", "doctor"]).unwrap();
    let mut transport = FixedReplyTransport::success(failed_doctor_report());

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.contains("driver: error"), "{}", result.stdout);
    assert!(
        result.stdout.contains("verdict: failed"),
        "{}",
        result.stdout
    );
    assert!(
        result.stderr.is_empty(),
        "a diagnosis is a result, not an error: {}",
        result.stderr
    );
}

#[test]
fn ipc_doctor_json_is_one_document_with_a_verdict() {
    let cli = parse(["adpi", "doctor", "--json"]).unwrap();
    let mut transport = FixedReplyTransport::success(failed_doctor_report());

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stderr.is_empty(), "{}", result.stderr);
    let value: serde_json::Value =
        serde_json::from_str(result.stdout.trim_end()).expect("stdout is one JSON document");
    assert_eq!(value["verdict"], "failed");
    assert_eq!(value["driver"]["state"], "missing");
}

#[test]
fn ipc_doctor_rejects_a_response_that_is_not_a_doctor_report() {
    let cli = parse(["adpi", "doctor"]).unwrap();
    let mut transport = FixedReplyTransport::success(not_loaded_doctor_response());

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(
        result.stdout.is_empty(),
        "a schema mismatch is not a report: {}",
        result.stdout
    );
    assert!(
        result.stderr.contains("DoctorReport"),
        "the contract violation must be named: {}",
        result.stderr
    );
    assert!(
        result.stderr.contains("doctor --local"),
        "the operator needs a usable next step: {}",
        result.stderr
    );
}

#[test]
fn service_error_codes_are_preserved_in_json_errors() {
    let cli = parse(["adpi", "domains", "add", "example.com", "--json"]).unwrap();
    let mut transport =
        FixedReplyTransport::error("access_denied", "command requires administrator rights");

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    let value: serde_json::Value =
        serde_json::from_str(result.stderr.trim_end()).expect("stderr is one JSON error");
    assert_eq!(value["status"], "error");
    assert_eq!(value["code"], "access_denied");
    assert!(value["message"].as_str().unwrap().contains("administrator"));
}

#[test]
fn non_doctor_commands_render_operator_text_unless_json_is_requested() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = FixedReplyTransport::success(serde_json::json!({
        "service": "AdaptiveDPI",
        "version": "0.1.0",
        "state": "running",
        "paused": false,
        "uptime_secs": 3,
        "domains": 2,
        "ipc_requests": 4,
        "windivert": "not_loaded"
    }));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        result.stdout.contains("state: running"),
        "{}",
        result.stdout
    );
    assert!(result.stdout.contains("domains: 2"), "{}", result.stdout);
    assert!(
        !result.stdout.contains("\"state\""),
        "text output must not be raw JSON: {}",
        result.stdout
    );
    assert!(result.stderr.is_empty(), "{}", result.stderr);
}

#[test]
fn auto_switch_is_an_explicit_enable_or_disable_command() {
    let enable = parse(["adpi", "auto-switch", "enable"]).unwrap();
    assert_eq!(enable.command, CliCommand::AutoSwitch { enabled: true });
    assert_eq!(
        enable.to_request().unwrap().command,
        Command::AutoSwitch { enabled: true }
    );

    let disable = parse(["adpi", "auto-switch", "disable"]).unwrap();
    assert_eq!(
        disable.to_request().unwrap().command,
        Command::AutoSwitch { enabled: false }
    );

    assert!(parse(["adpi", "auto-switch"]).is_err());
    assert!(parse(["adpi", "auto-switch", "on"]).is_err());
    assert!(parse(["adpi", "auto-switch", "enable", "extra"]).is_err());
}

#[test]
fn status_renders_active_strategy_and_last_switch_reason() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = FixedReplyTransport::success(serde_json::json!({
        "service": "AdaptiveDPI",
        "state": "running",
        "selection": {
            "auto_switch": true,
            "domains": [{
                "domain": "example.com",
                "active_strategy": "tls_split",
                "last_switch_reason": "sustained_advantage",
                "switches": 2
            }]
        }
    }));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        result.stdout.contains("selection: auto_switch=true"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains(
            "example.com: strategy=tls_split last_switch_reason=sustained_advantage switches=2"
        ),
        "{}",
        result.stdout
    );
}

#[test]
fn status_text_reports_fatal_pipeline_version_config_and_maintenance_scope() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = FixedReplyTransport::success(serde_json::json!({
        "service": "AdaptiveDPI",
        "version": "0.1.0",
        "state": "running",
        "paused": false,
        "uptime_secs": 12,
        "domains": 2,
        "ipc_requests": 3,
        "windivert": "loaded",
        "pipeline": "attached",
        "applied": true,
        "fatal": false,
        "pipeline_version": 4,
        "skipped_rules": ["*.wild.example"],
        "config": { "storage": "file", "version": 7 },
        "maintenance_scope": "scm",
        "selection": { "auto_switch": false, "domains": [] }
    }));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    for expected in [
        "fatal: false",
        "pipeline_version: 4",
        "skipped_rules: [\"*.wild.example\"]",
        "config: storage=file version=7",
        "maintenance_scope: scm",
    ] {
        assert!(
            result.stdout.contains(expected),
            "text status must include {expected:?}: {}",
            result.stdout
        );
    }
}

#[test]
fn auto_switch_text_output_reports_the_gate() {
    let cli = parse(["adpi", "auto-switch", "enable"]).unwrap();
    let mut transport = FixedReplyTransport::success(serde_json::json!({
        "auto_switch": true,
        "selection": { "auto_switch": true, "domains": [] }
    }));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        result.stdout.contains("auto_switch: true"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("selection: auto_switch=true"),
        "{}",
        result.stdout
    );
}

#[test]
fn domains_list_renders_a_domain_table() {
    let cli = parse(["adpi", "domains", "add", "*.wild.example"]).unwrap();
    let mut transport = FixedReplyTransport::success(serde_json::json!({
        "domains": ["example.com", "*.wild.example"],
        "count": 2
    }));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stdout.contains("domains (2):"), "{}", result.stdout);
    assert!(
        result.stdout.contains("*.wild.example"),
        "{}",
        result.stdout
    );
}

#[test]
fn json_success_is_a_single_compact_document_on_stdout() {
    let cli = parse(["adpi", "status", "--json"]).unwrap();
    let mut transport =
        FixedReplyTransport::success(serde_json::json!({"state": "running", "domains": 0}));

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stderr.is_empty(), "{}", result.stderr);
    let value: serde_json::Value =
        serde_json::from_str(result.stdout.trim_end()).expect("stdout is JSON");
    assert_eq!(value["state"], "running");
}

#[test]
fn a_slow_transport_hits_the_deadline_and_says_the_outcome_is_unknown() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = SlowTransport {
        delay: Duration::from_millis(40),
    };

    let started = Instant::now();
    let result = run_with_streams_timeout(&cli, &mut transport, Duration::from_millis(150));
    let elapsed = started.elapsed();

    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(
        result.stderr.contains("outcome is unknown"),
        "a timeout must not claim the command failed: {}",
        result.stderr
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "the budget must be spent before giving up: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "the deadline must bound the wait: {elapsed:?}"
    );
}

#[test]
fn a_deadline_timeout_keeps_a_machine_readable_code() {
    let cli = parse(["adpi", "status", "--json"]).unwrap();
    let mut transport = SlowTransport {
        delay: Duration::from_millis(80),
    };

    let result = run_with_streams_timeout(&cli, &mut transport, Duration::from_millis(120));

    assert_eq!(result.code, ExitCode::Runtime);
    let value: serde_json::Value =
        serde_json::from_str(result.stderr.trim_end()).expect("stderr is a JSON error");
    assert_eq!(value["code"], "timeout");
}

#[test]
fn legitimate_would_block_delays_are_not_reported_as_timeouts() {
    let cli = parse(["adpi", "status"]).unwrap();
    let mut transport = WouldBlockOnceTransport { calls: 0 };

    let result = run_with_streams(&cli, &mut transport);

    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stderr.is_empty(), "{}", result.stderr);
}

fn legacy_config_dir() -> std::path::PathBuf {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let service = fs::read_to_string(dir.join("service.toml")).unwrap();
    let legacy: String = service
        .lines()
        .filter(|line| !line.trim_start().starts_with("version"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(dir.join("service.toml"), legacy).unwrap();
    dir
}

#[test]
fn config_validate_surfaces_migration_warnings() {
    let dir = legacy_config_dir();

    let cli = parse(["adpi", "config", "validate", dir.to_str().unwrap()]).unwrap();
    let result = run_with_streams(&cli, &mut closed_transport());

    assert_eq!(result.code, ExitCode::Ok);
    assert_eq!(result.stdout, "configuration valid\n");
    assert!(
        result.stderr.contains("schema.version_defaulted"),
        "a silent migration is a trap: {}",
        result.stderr
    );

    let cli = parse([
        "adpi",
        "config",
        "validate",
        dir.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    let result = run_with_streams(&cli, &mut closed_transport());
    assert!(result.stderr.is_empty(), "{}", result.stderr);
    let value: serde_json::Value = serde_json::from_str(result.stdout.trim_end()).unwrap();
    assert_eq!(value["status"], "valid");
    assert_eq!(value["warnings"][0]["code"], "schema.version_defaulted");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn config_apply_surfaces_migration_warnings_on_stderr_and_in_json() {
    let dir = legacy_config_dir();
    let path = dir.to_str().unwrap();
    let report = serde_json::json!({"old_version": 0, "new_version": 1});

    let cli = parse(["adpi", "config", "apply", path]).unwrap();
    let mut transport = FixedReplyTransport::success(report.clone());
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        !result.stdout.is_empty(),
        "the apply result stays on stdout"
    );
    assert!(
        result.stderr.contains("schema.version_defaulted"),
        "apply must not hide a migrated config: {}",
        result.stderr
    );

    let cli = parse(["adpi", "config", "apply", path, "--json"]).unwrap();
    let mut transport = FixedReplyTransport::success(report);
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Ok);
    assert!(result.stderr.is_empty(), "{}", result.stderr);
    let value: serde_json::Value =
        serde_json::from_str(result.stdout.trim_end()).expect("stdout is one JSON document");
    assert_eq!(value["new_version"], 1);
    assert_eq!(value["warnings"][0]["code"], "schema.version_defaulted");

    let cli = parse(["adpi", "config", "apply", path]).unwrap();
    let mut transport = FixedReplyTransport::error(
        "config_apply_unavailable",
        "configuration reload is missing",
    );
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Runtime);
    assert!(
        result.stderr.contains("schema.version_defaulted"),
        "warnings survive a failed apply: {}",
        result.stderr
    );
    assert!(
        result.stderr.contains("configuration reload is missing"),
        "the service error is still reported: {}",
        result.stderr
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn config_apply_reports_a_service_side_restart_warning() {
    let dir = legacy_config_dir();
    let path = dir.to_str().unwrap();
    let service_warning = serde_json::json!({
        "code": "capture.restart_required",
        "message": "capture filter settings changed; restart the service so the WinDivert filter is rebuilt",
    });
    // The service echoes the same migration warning the CLI produced locally;
    // the merged output must keep one copy, not two.
    let echoed_local = serde_json::json!({
        "code": "schema.version_defaulted",
        "message": "service.toml has no version field; assumed schema version 1",
    });
    let report = serde_json::json!({
        "old_version": 1,
        "new_version": 2,
        "warnings": [service_warning.clone(), echoed_local],
    });

    let cli = parse(["adpi", "config", "apply", path]).unwrap();
    let mut transport = FixedReplyTransport::success(report.clone());
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Ok);
    assert!(
        result.stderr.contains("capture.restart_required"),
        "a filter change must not look fully applied: {}",
        result.stderr
    );
    assert!(
        result.stderr.contains("restart the service"),
        "the operator is told what to do: {}",
        result.stderr
    );

    let cli = parse(["adpi", "config", "apply", path, "--json"]).unwrap();
    let mut transport = FixedReplyTransport::success(report);
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Ok);
    let value: serde_json::Value =
        serde_json::from_str(result.stdout.trim_end()).expect("stdout is one JSON document");
    let warnings = value["warnings"]
        .as_array()
        .expect("json output keeps the warnings array");
    assert!(
        warnings
            .iter()
            .any(|warning| warning["code"] == "capture.restart_required"),
        "the service warning survives json output: {warnings:?}"
    );
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| warning["code"] == "schema.version_defaulted")
            .count(),
        1,
        "local warnings are not duplicated by the service copy"
    );
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| warning["code"] == "capture.restart_required")
            .count(),
        1,
        "the service warning appears exactly once"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn update_check_wording_distinguishes_a_check_from_an_install() {
    let check = run_with_streams(
        &parse(["adpi", "update", "--check"]).unwrap(),
        &mut closed_transport(),
    );
    assert_eq!(check.code, ExitCode::Usage);
    assert!(
        check.stderr.contains("ADPI_INSTALL_ROOT"),
        "the required install root is named: {}",
        check.stderr
    );

    // Check-only needs the same install root: the installed version decides
    // whether a release is an update at all.
    let install = run_with_streams(&parse(["adpi", "update"]).unwrap(), &mut closed_transport());
    assert_eq!(install.code, ExitCode::Usage);
    assert!(!install.stderr.contains("--check"), "{}", install.stderr);
    assert!(
        install.stderr.contains("ADPI_INSTALL_ROOT"),
        "{}",
        install.stderr
    );
}

struct MissingArtifactRunner;

impl ServiceCommandRunner for MissingArtifactRunner {
    fn install(&self, _options: InstallOptions) -> Result<InstallReport, ServiceControlError> {
        Err(ServiceControlError::Io(
            "C:/package/adpi-service.exe is missing: the portable package is incomplete".to_owned(),
        ))
    }

    fn start(&self) -> Result<ScmState, ServiceControlError> {
        panic!("install error test must not start a service")
    }

    fn stop(&self) -> Result<ScmState, ServiceControlError> {
        panic!("install error test must not stop a service")
    }

    fn uninstall(&self, _options: InstallOptions) -> Result<UninstallReport, ServiceControlError> {
        Err(ServiceControlError::InstallRecord(
            "C:/ProgramData/AdaptiveDPI/install.json cannot be read: no install record exists"
                .to_owned(),
        ))
    }
}

#[test]
fn install_and_uninstall_report_real_artifact_errors_on_stderr() {
    let runner = MissingArtifactRunner;
    let install = run_service_command(&parse(["adpi", "install"]).unwrap(), &runner);
    assert_eq!(install.code, ExitCode::Runtime);
    assert!(install.stdout.is_empty(), "{}", install.stdout);
    assert!(install.stderr.contains("adpi-service.exe is missing"));
    assert!(!install.stderr.contains("not implemented"));

    let uninstall = run_service_command(&parse(["adpi", "uninstall"]).unwrap(), &runner);
    assert_eq!(uninstall.code, ExitCode::Runtime);
    assert!(uninstall.stdout.is_empty(), "{}", uninstall.stdout);
    assert!(uninstall.stderr.contains("install.json cannot be read"));
    assert!(!uninstall.stderr.contains("not implemented"));
}

#[test]
fn process_exit_codes_follow_the_documented_contract() {
    let exe = env!("CARGO_BIN_EXE_adpi-cli");
    let run = |args: &[&str]| {
        std::process::Command::new(exe)
            .args(args)
            .output()
            .expect("run adpi-cli")
    };

    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("exit codes"), "{help_text}");
    assert!(
        help_text.contains("production data path attaches the packet pipeline"),
        "composition help must describe the attached production pipeline: {help_text}"
    );
    assert!(
        help_text.contains("control_only") && help_text.contains("not_attached"),
        "composition help must name the control-only and standalone exceptions: {help_text}"
    );
    assert!(help.stderr.is_empty());

    let unknown = run(&["definitely-not-a-command"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("usage error"),
        "{}",
        String::from_utf8_lossy(&unknown.stderr)
    );

    let json_usage = run(&["--json", "definitely-not-a-command"]);
    assert_eq!(json_usage.status.code(), Some(2));
    assert!(json_usage.stdout.is_empty());
    let usage_error: serde_json::Value =
        serde_json::from_slice(&json_usage.stderr).expect("usage error is JSON when --json is set");
    assert_eq!(usage_error["status"], "error");
    assert_eq!(usage_error["code"], "usage");

    // A local command with no external side effects still follows the same
    // process exit/stdout/stderr contract. Service commands themselves are not
    // launched here because their production runner opens the real SCM.
    let update = run(&["update", "--check"]);
    assert_eq!(update.status.code(), Some(2));
    assert!(update.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&update.stderr).contains("ADPI_INSTALL_ROOT"),
        "{}",
        String::from_utf8_lossy(&update.stderr)
    );

    let config_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let validate = run(&["config", "validate", config_dir.to_str().unwrap()]);
    assert_eq!(validate.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&validate.stdout),
        "configuration valid\n"
    );

    let json_doctor = run(&["doctor", "--local", "--json"]);
    let report: serde_json::Value =
        serde_json::from_slice(&json_doctor.stdout).expect("local doctor prints JSON");
    let expected = match report["verdict"].as_str().expect("verdict label") {
        "healthy" => 0,
        "degraded" | "failed" => 1,
        other => panic!("unexpected verdict: {other}"),
    };
    assert_eq!(json_doctor.status.code(), Some(expected));

    let text_doctor = run(&["doctor", "--local"]);
    assert_eq!(text_doctor.status.code(), Some(expected));
    assert!(String::from_utf8_lossy(&text_doctor.stdout).contains("verdict:"));

    // A remote command without a reachable service must fail in JSON on the
    // same build-off platform pair, never as plain text on stderr. On a
    // machine where the service is installed and running this section
    // cannot apply, so it skips explicitly instead of failing.
    let json_status = run(&["status", "--json"]);
    if json_status.status.code() == Some(0) {
        eprintln!(
            "skip: a live AdaptiveDPI service answered status; \
             the no-service assertions do not apply on this machine"
        );
        return;
    }
    assert!(json_status.stdout.is_empty());
    let status_error: serde_json::Value = serde_json::from_slice(&json_status.stderr)
        .expect("status --json errors are JSON, not plain text");
    assert_eq!(status_error["status"], "error");
    assert!(status_error["code"].is_string(), "{status_error}");
}

#[test]
fn process_doctor_json_transport_error_is_exactly_one_json_document() {
    let exe = env!("CARGO_BIN_EXE_adpi-cli");
    // doctor --json talks to the service; when one is live it succeeds
    // instead of reporting a transport error, so skip explicitly.
    let probe = std::process::Command::new(exe)
        .args(["status", "--json"])
        .output()
        .expect("run adpi-cli status probe");
    if probe.status.code() == Some(0) {
        eprintln!(
            "skip: a live AdaptiveDPI service answered status; \
             the transport-error assertions do not apply on this machine"
        );
        return;
    }
    let output = std::process::Command::new(exe)
        .args(["doctor", "--json"])
        .output()
        .expect("run adpi-cli");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert!(!stderr.is_empty());
    assert!(
        !stderr.contains("hint:"),
        "JSON errors must not grow a plain-text hint: {stderr}"
    );
    let value: serde_json::Value = serde_json::from_str(stderr.trim_end())
        .expect("the whole stderr must parse as one JSON document");
    assert_eq!(value["status"], "error");
    assert_eq!(value["code"], "transport_closed");
}

#[test]
fn config_apply_reports_the_service_error_code_and_leaves_stdout_empty() {
    let dir = temp_dir();
    copy_valid_config(&dir);
    let path = dir.to_str().unwrap();

    let cli = parse(["adpi", "config", "apply", path]).unwrap();
    let mut transport = FixedReplyTransport::error(
        "config_apply_unavailable",
        "configuration reload is not wired to the pipeline in this build",
    );
    let result = run_with_streams(&cli, &mut transport);
    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert_eq!(
        result.stderr,
        "configuration reload is not wired to the pipeline in this build"
    );

    let cli = parse(["adpi", "config", "apply", path, "--json"]).unwrap();
    let mut transport = FixedReplyTransport::error(
        "config_apply_unavailable",
        "configuration reload is not wired to the pipeline in this build",
    );
    let result = run_with_streams(&cli, &mut transport);
    let value: serde_json::Value =
        serde_json::from_str(result.stderr.trim_end()).expect("stderr is JSON");
    assert_eq!(value["code"], "config_apply_unavailable");

    let _ = fs::remove_dir_all(dir);
}
