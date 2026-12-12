//! Read-only contract checks against the real `adpi-cli` binary.
//!
//! The lifecycle commands run only when they cannot mutate anything: a
//! non-elevated token with no installed `AdaptiveDPI` service. Every
//! lifecycle command checks elevation before any SCM or filesystem effect,
//! so a non-elevated call deterministically answers `admin_required` with
//! exit 1 and empty stdout. An elevated token or a present service skips
//! the lifecycle checks with an explicit message instead of touching a real
//! service.
//!
//! CI coverage limitation (explicit, not hidden): hosted runners start
//! elevated, so this file cannot exercise the real binary's end-to-end
//! refusal there. What CI does cover without elevation is the refusal
//! *document* contract - exit 1, empty stdout, one JSON error document with
//! `code: admin_required` for install/start/stop/uninstall - in the adpi-cli
//! unit test `lifecycle_refusals_keep_the_error_document_contract`, which
//! injects the administrative refusal through the production command seam.
//! This file adds the real-binary check on a non-elevated runner. On a
//! runner that must be non-elevated set
//! `ADPI_CONTRACT_REQUIRE_UNELEVATED=1`: the skip then becomes a hard
//! failure, so a de-elevation regression cannot pass as a green skip.
//! The checks pin the contract the live window relies on (exit codes 0/1/2,
//! one JSON document on stdout for success, one JSON error document on
//! stderr for `--json` failures) so a change in the CLI is caught before a
//! maintenance window.
//!
//! The binary is discovered from `ADPI_WINDOW_REAL_CLI` or as the sibling of
//! this test executable in the Cargo profile directory. On Windows a missing
//! binary is a hard failure: the window cannot be verified against a CLI it
//! cannot see. The test never builds or downloads anything itself.

use std::path::PathBuf;
use std::process::Command;

use adpi_window::{parse_cli_error_document, parse_status_document};

#[cfg(windows)]
use adpi_window::{
    parse_install_report, verify_state_document, verify_uninstall_document, CliStep,
    ElevationCheck, TokenElevation,
};

fn adpi_cli() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("ADPI_WINDOW_REAL_CLI") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    // Cargo may run the integration test from a build-script output
    // directory below the profile directory, so walk a bounded number of
    // ancestors looking for the sibling CLI binary instead of assuming a
    // fixed depth.
    let test_exe = std::env::current_exe().ok()?;
    for ancestor in test_exe.ancestors().skip(1).take(8) {
        let candidate = ancestor.join("adpi-cli.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn run(cli: &PathBuf, args: &[&str]) -> std::process::Output {
    Command::new(cli).args(args).output().expect("run adpi-cli")
}

#[test]
fn real_adpi_cli_exit_codes_and_documents_are_parsed() {
    #[cfg(windows)]
    let cli = adpi_cli().unwrap_or_else(|| {
        panic!(
            "real adpi-cli.exe not found: build it first with `cargo build -p adpi-cli --locked --target x86_64-pc-windows-gnu` and re-run this test, or set ADPI_WINDOW_REAL_CLI to its absolute path; this contract test never builds or downloads anything itself"
        )
    });
    #[cfg(not(windows))]
    let Some(cli) = adpi_cli() else {
        eprintln!("skip: set ADPI_WINDOW_REAL_CLI to run this contract test off Windows");
        return;
    };
    eprintln!("using real adpi-cli: {}", cli.display());

    // help: exit 0, usage on stdout, no stderr.
    let output = run(&cli, &["--help"]);
    assert_eq!(output.status.code(), Some(0), "real --help must exit 0");
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(stdout.contains("AdaptiveDPI commands (exit codes: 0 ok, 1 runtime, 2 usage)"));
    assert!(stdout.contains("status"));
    assert!(stdout.contains("install"));
    assert!(output.stderr.is_empty(), "help must not write stderr");

    // status --json with no service: the read-only command fails with exit 1
    // and exactly one machine-readable error document on stderr. Where a
    // live service answers instead, the no-service section skips explicitly.
    let output = run(&cli, &["status", "--json"]);
    if output.status.code() == Some(0) {
        eprintln!(
            "skip: a live AdaptiveDPI service answered status; \
             the no-service assertions do not apply on this machine"
        );
        return;
    }
    assert_eq!(
        output.status.code(),
        Some(1),
        "a status without a service must be a runtime error, got stdout {:?} stderr {:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "a failed status must keep stdout empty: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    let document = parse_cli_error_document(&stderr)
        .unwrap_or_else(|| panic!("real --json error document must parse: {stderr:?}"));
    assert_eq!(document.status, "error");
    assert!(!document.code.is_empty());
    assert!(document.message.is_ascii(), "{:?}", document.message);
    // The error document is not a status document: the window must never
    // mistake one for an attached pipeline.
    assert!(parse_status_document(&stderr).is_err());

    // status without --json: the same runtime exit code, plain text stderr.
    let output = run(&cli, &["status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(!stderr.trim().is_empty());
    assert!(
        parse_cli_error_document(&stderr).is_none(),
        "plain mode must not print a JSON document"
    );

    // Usage errors exit 2 and keep the JSON contract in --json mode.
    let output = run(&cli, &["not-a-command", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    let document = parse_cli_error_document(&stderr).expect("usage error document");
    assert_eq!(document.code, "usage");

    let output = run(&cli, &["status", "--json", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert_eq!(
        parse_cli_error_document(&stderr)
            .expect("duplicate --json document")
            .code,
        "usage"
    );
}

/// Environment flag that turns the elevated-token skip into a failure.
///
/// Set it on a runner that is supposed to be de-elevated; the test then
/// proves the real CLI refusal instead of silently skipping.
const REQUIRE_UNELEVATED_ENV: &str = "ADPI_CONTRACT_REQUIRE_UNELEVATED";

/// Non-destructive lifecycle-document checks against the real `adpi-cli`.
///
/// Runs only on a non-elevated token with no installed `AdaptiveDPI`
/// service (checked read-only via `sc.exe query`): every lifecycle command
/// refuses a non-admin caller with `admin_required` before any side effect.
/// An elevated token or a present service skips with an explicit message;
/// with `ADPI_CONTRACT_REQUIRE_UNELEVATED=1` the elevated case fails instead.
/// Refusals are parsed by the same production parsers the window uses, and
/// the documented success shapes are pinned against canned documents.
#[cfg(windows)]
#[test]
fn real_adpi_cli_lifecycle_documents_are_parsed() {
    let cli = adpi_cli().unwrap_or_else(|| {
        panic!(
            "real adpi-cli.exe not found: build it first with `cargo build -p adpi-cli --locked --target x86_64-pc-windows-gnu` and re-run this test, or set ADPI_WINDOW_REAL_CLI to its absolute path; this contract test never builds or downloads anything itself"
        )
    });
    eprintln!("using real adpi-cli: {}", cli.display());

    match TokenElevation.is_elevated() {
        Ok(false) => {}
        Ok(true) => {
            let required = std::env::var_os(REQUIRE_UNELEVATED_ENV)
                .is_some_and(|value| !value.is_empty() && value != "0");
            assert!(
                !required,
                "the real lifecycle refusal needs a non-elevated token, but {REQUIRE_UNELEVATED_ENV} \
                 requires this runner to be de-elevated; run the test from a standard user shell"
            );
            eprintln!(
                "skip lifecycle: an elevated token could mutate a real service; the refusal document \
                 contract is covered without elevation by adpi-cli's \
                 lifecycle_refusals_keep_the_error_document_contract (set {REQUIRE_UNELEVATED_ENV}=1 \
                 to fail instead of skipping)"
            );
            return;
        }
        Err(error) => panic!("the elevation probe must stay readable: {error}"),
    }
    let present = Command::new("sc.exe")
        .args(["query", "AdaptiveDPI"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);
    if present {
        eprintln!("skip lifecycle: an AdaptiveDPI service is registered; refusing to touch it");
        return;
    }

    for step in ["install", "start", "stop", "uninstall"] {
        let output = run(&cli, &[step, "--json"]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "a non-elevated {step} must be a runtime refusal, got stdout {:?} stderr {:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "a refused {step} must keep stdout empty: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
        let document = parse_cli_error_document(&stderr).unwrap_or_else(|| {
            panic!("a refused {step} must print one JSON error document: {stderr:?}")
        });
        assert_eq!(document.status, "error");
        assert_eq!(document.code, "admin_required", "non-elevated {step}");
        assert!(document.message.is_ascii(), "{:?}", document.message);
    }

    // The fail-closed window parsers reject the empty stdout of a refusal.
    let refused_stdout = String::new();
    assert!(parse_install_report(&refused_stdout).is_err());
    assert!(verify_state_document(&refused_stdout, CliStep::Start, "running").is_err());
    assert!(verify_state_document(&refused_stdout, CliStep::Stop, "stopped").is_err());
    assert!(verify_uninstall_document(&refused_stdout).is_err());

    // The documented success shapes keep parsing through the same parsers.
    let report = parse_install_report(
        r#"{"status":"installed","install_root":"C:/Program Files/AdaptiveDPI","data_root":"C:/ProgramData/AdaptiveDPI","state":"stopped"}"#,
    )
    .expect("installed shape");
    assert_eq!(report.install_root, "C:/Program Files/AdaptiveDPI");
    assert_eq!(report.data_root, "C:/ProgramData/AdaptiveDPI");
    assert_eq!(report.state, "stopped");
    verify_state_document(
        r#"{"status":"ok","state":"running"}"#,
        CliStep::Start,
        "running",
    )
    .expect("start shape");
    verify_state_document(
        r#"{"status":"ok","state":"stopped"}"#,
        CliStep::Stop,
        "stopped",
    )
    .expect("stop shape");
    verify_uninstall_document(
        r#"{"status":"uninstalled","install_root":"C:/Program Files/AdaptiveDPI","data_root":"C:/ProgramData/AdaptiveDPI"}"#,
    )
    .expect("uninstall shape");
}

/// The elevation port never self-skips: it reports a real boolean on any
/// runner, elevated or not, so an elevated CI worker still exercises the
/// read-only probe even when the lifecycle refusals above skip.
#[cfg(windows)]
#[test]
fn elevation_port_is_readable_on_any_runner() {
    let elevated = TokenElevation
        .is_elevated()
        .expect("the elevation probe must stay readable");
    eprintln!("elevation probe reports elevated={elevated}");
}
