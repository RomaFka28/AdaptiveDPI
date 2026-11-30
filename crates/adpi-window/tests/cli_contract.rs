//! Process-level checks for the documented exit codes.
//!
//! Only usage paths run here: no hashing, no SCM query, no elevation, no
//! staging directory and no child process.

use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_adpi-window"))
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
