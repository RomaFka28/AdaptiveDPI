//! Process-level checks for the documented exit codes.
//!
//! Only usage paths run here: no hashing, no SCM query, no elevation, no
//! staging directory and no child process.

use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_adpi-window"))
}

fn live_args(dir: &std::path::Path) -> Vec<String> {
    let file = |name: &str| dir.join(name).display().to_string();
    let hex = "aa".repeat(32);
    vec![
        "--mode".to_owned(),
        "live".to_owned(),
        "--window-id".to_owned(),
        "window-1".to_owned(),
        "--commit".to_owned(),
        "01".repeat(20),
        "--binary".to_owned(),
        file("adpi-service.exe"),
        "--binary-sha256".to_owned(),
        hex.clone(),
        "--windivert-zip".to_owned(),
        file("WinDivert.zip"),
        "--windivert-zip-sha256".to_owned(),
        hex.clone(),
        "--output-dir".to_owned(),
        file("out"),
        "--probe".to_owned(),
        file("probe.exe"),
        "--probe-sha256".to_owned(),
        hex.clone(),
        "--probe-arg".to_owned(),
        "--proto".to_owned(),
        "--probe-timeout-ms".to_owned(),
        "5000".to_owned(),
        "--windivert-verifier".to_owned(),
        file("verify-windivert-package.ps1"),
        "--windivert-verifier-root".to_owned(),
        file("verifier-root"),
        "--cli".to_owned(),
        file("adpi-cli.exe"),
        "--cli-sha256".to_owned(),
        hex.clone(),
        "--command-timeout-ms".to_owned(),
        "30000".to_owned(),
        "--config-version".to_owned(),
        "7".to_owned(),
        "--filter-id".to_owned(),
        "filter-1".to_owned(),
    ]
}

#[test]
fn help_exits_zero_and_prints_usage() {
    let output = binary().arg("--help").output().expect("run");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    assert!(stdout.contains("adpi-window"));
    assert!(stdout.contains("--window-id"));
    assert!(stdout.contains("never runs Cargo"));
}

#[test]
fn missing_required_value_exits_two() {
    let output = binary().output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("missing required argument '--window-id'"));
    assert!(stderr.is_ascii());
}

#[test]
fn help_with_other_arguments_is_rejected() {
    let output = binary()
        .args(["--help", "--window-id", "x"])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("unknown argument '--help'"));
}

#[test]
fn unknown_argument_exits_two() {
    let output = binary().args(["--unknown", "x"]).output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("unknown argument '--unknown'"));
}

#[test]
fn invalid_mode_exits_two() {
    let output = binary().args(["--mode", "banana"]).output().expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("must be 'preflight' or 'live'"));
}

#[test]
fn live_mode_fails_closed_before_any_side_effect() {
    // `--mode live` is disabled until phase 2: the binary must reject it at
    // parse time with exit 2, so no install/start/status/probe/stop/uninstall
    // call can occur in any build. The debug-only opt-in is removed here, so
    // this is the release behavior too.
    let dir = std::env::temp_dir().join(format!("adpi-window-live-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let output = binary()
        .args(live_args(&dir))
        .env_remove("ADPI_WINDOW_ALLOW_LIVE")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("live mode is disabled until phase 2; preflight only"),
        "{stderr}"
    );
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
