//! Read-only contract checks against the real `adpi-cli` binary.
//!
//! Only `--help` and `status` run here: no install/start/stop/uninstall,
//! no service, no driver, no elevation and no network. The checks pin the
//! contract the live window relies on (exit codes 0/1/2, one JSON document on
//! stdout for success, one JSON error document on stderr for `--json`
//! failures) so a change in the CLI is caught before a maintenance window.
//!
//! The binary is discovered from `ADPI_WINDOW_REAL_CLI` or as the sibling of
//! this test executable in the Cargo profile directory. When it is absent the
//! test prints a skip line; it never builds or downloads anything.

use std::path::PathBuf;
use std::process::Command;

use adpi_window::{parse_cli_error_document, parse_status_document};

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
    let Some(cli) = adpi_cli() else {
        eprintln!("skip: build adpi-cli or set ADPI_WINDOW_REAL_CLI to run this contract test");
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
    // and exactly one machine-readable error document on stderr.
    let output = run(&cli, &["status", "--json"]);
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
