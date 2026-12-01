//! End-to-end dry-run rehearsal through the real binary.
//!
//! The dry run executes the complete window sequence against in-process fake
//! ports and this same binary as the harmless probe helper: exclusive
//! staging, the five-step journal, status polling through the real
//! `CliStatusSampler`, the job-object probe, the foreign-state restore and
//! evidence publication all run. It never touches elevation, the SCM, a
//! driver, the network or Cargo.
#![cfg(feature = "live-mode")]

use std::path::{Path, PathBuf};
use std::process::Command;

use adpi_window::{
    Evidence, FileHasher, Outcome, RunMode, EVIDENCE_DRYRUN_DIGEST_FILE, EVIDENCE_DRYRUN_FILE,
    EVIDENCE_FINAL_DIGEST_FILE, EVIDENCE_FINAL_FILE,
};
use serde_json::Value;

static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_root() -> PathBuf {
    let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "adpi-window-dry-run-{}-{unique}",
        std::process::id()
    ))
}

fn find_file(root: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|file| file == name) {
                return Some(path);
            }
        }
    }
    None
}

#[test]
fn dry_run_rehearses_the_full_sequence_and_publishes_complete_evidence() {
    let root = temp_root();
    std::fs::create_dir_all(&root).expect("temp root");
    let output = root.join("out");
    let file = |name: &str| root.join(name).display().to_string();
    let args = vec![
        "--mode".to_owned(),
        "dry-run".to_owned(),
        "--window-id".to_owned(),
        "window-dry".to_owned(),
        "--commit".to_owned(),
        "01".repeat(20),
        "--binary".to_owned(),
        file("adpi-service.exe"),
        "--binary-sha256".to_owned(),
        "aa".repeat(32),
        "--windivert-zip".to_owned(),
        file("WinDivert.zip"),
        "--windivert-zip-sha256".to_owned(),
        "aa".repeat(32),
        "--output-dir".to_owned(),
        output.display().to_string(),
        "--probe".to_owned(),
        file("probe.exe"),
        "--probe-sha256".to_owned(),
        "aa".repeat(32),
        "--probe-arg".to_owned(),
        "--proto".to_owned(),
        "--probe-arg".to_owned(),
        "=https".to_owned(),
        "--probe-timeout-ms".to_owned(),
        "5000".to_owned(),
        "--windivert-verifier".to_owned(),
        file("verify-windivert-package.ps1"),
        "--windivert-verifier-root".to_owned(),
        root.display().to_string(),
        "--cli".to_owned(),
        file("adpi-cli.exe"),
        "--cli-sha256".to_owned(),
        "aa".repeat(32),
        "--command-timeout-ms".to_owned(),
        "30000".to_owned(),
    ];
    let output_result = Command::new(env!("CARGO_BIN_EXE_adpi-window"))
        .args(&args)
        .env("ADPI_WINDOW_ALLOW_LIVE", "1")
        .output()
        .expect("run the dry run");
    let stdout = String::from_utf8_lossy(&output_result.stdout);
    let stderr = String::from_utf8_lossy(&output_result.stderr);
    assert_eq!(
        output_result.status.code(),
        Some(0),
        "stdout: {stdout}
stderr: {stderr}"
    );
    let summary: Value = serde_json::from_str(stdout.trim()).expect("summary JSON");
    assert_eq!(summary["mode"], "dry-run");
    assert_eq!(summary["outcome"], "pass");
    assert_eq!(summary["config_version"], 7);
    assert_eq!(summary["restore_action"], "start");

    let dryrun_path = find_file(&output, EVIDENCE_DRYRUN_FILE).expect("dry-run evidence");
    assert!(
        find_file(&output, EVIDENCE_FINAL_FILE).is_none(),
        "a rehearsal must never publish final evidence"
    );
    let evidence: Evidence =
        serde_json::from_slice(&std::fs::read(&dryrun_path).expect("read evidence"))
            .expect("parse evidence");
    assert_eq!(evidence.mode, RunMode::DryRun);
    assert_eq!(evidence.outcome, Outcome::Pass);
    assert_eq!(
        evidence.schema_version,
        adpi_window::EVIDENCE_SCHEMA_VERSION
    );
    assert_eq!(evidence.config_version, Some(7));
    assert_eq!(evidence.filter_id, None);
    assert_eq!(evidence.counters.probe_exit_code, Some(0));
    assert!(evidence.counters.total_processes >= 1);
    assert_eq!(evidence.transitions.len(), 5);
    for entry in &evidence.transitions {
        assert_eq!(entry.service, "WinDivert");
    }
    assert_eq!(
        evidence.transitions[3].windivert,
        adpi_window::WindivertState::NotRunning
    );
    assert_eq!(
        evidence.transitions[4].windivert,
        adpi_window::WindivertState::Running
    );
    let restore = evidence.restore.as_ref().expect("restore record");
    assert_eq!(restore.action, adpi_window::RestoreAction::Start);
    // The rehearsal names the real running controller and hashes the same
    // executable bytes. Its manifest fields are placeholders: no staged
    // manifest or package pin is attested by a dry run.
    assert!(evidence.controller_path.ends_with("adpi-window.exe"));
    assert!(evidence.controller_path.is_ascii());
    let controller = PathBuf::from(env!("CARGO_BIN_EXE_adpi-window"));
    assert_eq!(
        evidence.controller_sha256,
        adpi_window::CngHasher
            .sha256_file(&controller)
            .expect("controller hash")
    );
    assert_eq!(evidence.controller_sha256.len(), 64);
    assert_eq!(evidence.controller_manifest_sha256.len(), 64);
    assert_eq!(evidence.controller_manifest_commit, "01".repeat(20));
    assert_eq!(evidence.commit, evidence.controller_manifest_commit);
    let lifecycle: Vec<&str> = evidence
        .commands
        .iter()
        .map(|command| command.step.as_str())
        .filter(|step| *step != "status")
        .collect();
    assert_eq!(lifecycle, vec!["install", "start", "stop", "uninstall"]);
    assert!(
        evidence
            .commands
            .iter()
            .filter(|command| command.step == "status")
            .count()
            >= 2
    );
    // The rehearsal produced a passing artifact only after cleanup; the
    // pending checkpoint is renamed, not left behind. The dry-run digest
    // sidecar accompanies the artifact, exactly like the final sidecar.
    let staging = dryrun_path.parent().expect("staging");
    assert!(!staging.join("evidence.pending.json").exists());
    assert!(staging.join(EVIDENCE_DRYRUN_DIGEST_FILE).exists());
    assert!(!staging.join(EVIDENCE_FINAL_FILE).exists());
    assert!(!staging.join(EVIDENCE_FINAL_DIGEST_FILE).exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_probe_helper_is_harmless_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_adpi-window"))
        .arg("--dry-run-probe")
        .output()
        .expect("run the helper");
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("dry-run probe: ok"));
}
