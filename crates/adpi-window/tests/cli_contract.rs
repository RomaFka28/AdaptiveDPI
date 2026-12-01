//! Process-level checks for the documented exit codes.
//!
//! Only usage paths and pure document builders run here: no hashing, no SCM
//! query, no elevation, no staging directory and no side effect.

use std::collections::BTreeMap;
use std::process::Command;

use adpi_window::{
    parse, preflight_document, Invocation, PreflightReport, ServiceObservation, WindivertState,
};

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
    assert!(stderr.contains("must be 'preflight', 'live' or 'dry-run'"));
}

#[cfg(not(feature = "live-mode"))]
#[test]
fn live_mode_fails_closed_before_any_side_effect() {
    // The packaging binary must reject `--mode live` at parse time with
    // exit 2, so no install/start/status/probe/stop/uninstall call can occur.
    // The opt-in variable is removed here, so this is the release behavior
    // too.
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
        stderr.contains("live mode requires the live-window build"),
        "{stderr}"
    );
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "live-mode"))]
#[test]
fn live_mode_cannot_be_enabled_by_the_environment_in_a_packaged_build() {
    // The integration test links the binary built without cfg(test) and
    // without the live-mode feature: this is the packaging predicate. Setting
    // the old debug opt-in variable must still fail closed at parse.
    let dir = std::env::temp_dir().join(format!("adpi-window-live-env-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let output = binary()
        .args(live_args(&dir))
        .env("ADPI_WINDOW_ALLOW_LIVE", "1")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("live mode requires the live-window build"),
        "{stderr}"
    );
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A live-window build is capable but still non-default: without the
/// per-run opt-in, `--mode live` stops at parse with exit 2 and no side
/// effect.
#[cfg(feature = "live-mode")]
#[test]
fn live_build_requires_the_per_run_opt_in() {
    let dir = std::env::temp_dir().join(format!("adpi-window-live-optin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let output = binary()
        .args(live_args(&dir))
        .env_remove("ADPI_WINDOW_ALLOW_LIVE")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("ADPI_WINDOW_ALLOW_LIVE=1"), "{stderr}");
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A packaging build rejects the dry run exactly like live: exit 2 with the
/// same precise message, before any file, hash or child process.
#[cfg(not(feature = "live-mode"))]
#[test]
fn dry_run_fails_closed_in_a_packaged_build() {
    let dir = std::env::temp_dir().join(format!("adpi-window-dry-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let mut args = live_args(&dir);
    let mode = args
        .iter()
        .position(|arg| arg == "live")
        .expect("mode value");
    args[mode] = "dry-run".to_owned();
    let output = binary()
        .args(&args)
        .env("ADPI_WINDOW_ALLOW_LIVE", "1")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("live mode requires the live-window build"),
        "{stderr}"
    );
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// With the dedicated non-default feature the opt-in opens the parse path,
/// but the window still fails closed before any side effect: the fixture
/// files do not exist, so point-of-use validation rejects the run with exit 3
/// and the output directory is never created.
#[cfg(feature = "live-mode")]
#[test]
fn live_opt_in_opens_only_the_parse_path_without_side_effects() {
    let dir = std::env::temp_dir().join(format!("adpi-window-live-open-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let output = binary()
        .args(live_args(&dir))
        .env("ADPI_WINDOW_ALLOW_LIVE", "1")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        !stderr.contains("live mode is disabled"),
        "the feature must open the live path: {stderr}"
    );
    assert!(!dir.join("out").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preflight_document_exposes_readiness_contract() {
    let dir =
        std::env::temp_dir().join(format!("adpi-window-preflight-doc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let mut args = live_args(&dir);
    for value in args.iter_mut() {
        if value == "live" {
            *value = "preflight".to_owned();
        }
    }
    // The fixture paths live directly in `dir`, so the fake checkout root is
    // a sibling directory: containment passes without hiding any input.
    let root = dir.join("repo-root");
    std::fs::create_dir_all(&root).expect("fake checkout root");
    let Invocation::Run(spec) = parse(&args, &BTreeMap::new(), Some(&root)).expect("parse") else {
        panic!("expected a window");
    };
    let mut observation = ServiceObservation::new(WindivertState::Running);
    observation.image_path = Some("C:\\drivers\\WinDivert64.sys".to_owned());
    let report = PreflightReport {
        windivert: observation,
        pre_existing_install: true,
        output_dir_exists: false,
        install_root_exists: true,
        data_root_exists: true,
        adpi_service: WindivertState::NotRunning,
        elevated: true,
        ready: false,
        not_ready_reason: Some(
            "AdaptiveDPI install record already exists; AdaptiveDPI install root '%ProgramFiles%\\AdaptiveDPI' already exists; AdaptiveDPI data root '%ProgramData%\\AdaptiveDPI' already exists; AdaptiveDPI service is 'not_running'; expected absent"
                .to_owned(),
        ),
        observed_unix_ms: 42,
    };
    let document = preflight_document(&spec, &report);
    assert_eq!(document["ready"], false);
    assert_eq!(document["elevated"], true);
    assert_eq!(document["pre_existing_install"], true);
    assert_eq!(document["output_dir_exists"], false);
    assert_eq!(document["install_root_exists"], true);
    assert_eq!(document["data_root_exists"], true);
    assert_eq!(document["adpi_service"], "not_running");
    assert_eq!(document["windivert_start_type"], "unknown");
    assert_eq!(
        document["windivert_image_path"],
        "C:\\drivers\\WinDivert64.sys"
    );
    assert_eq!(document["observed_unix_ms"], 42);
    assert!(document["not_ready_reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("install record")));
    assert_eq!(document["transitions"][0]["step"], "pre_window");
    let _ = std::fs::remove_dir_all(&dir);
}
