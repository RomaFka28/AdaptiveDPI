//! Тесты отката и файлового installer внутри временного install root.
//!
//! Реальная установка AdaptiveDPI не затрагивается: каждый тест работает в
//! собственном временном каталоге.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_service::update::{
    apply_update, sha256, InstallRoot, ReleaseVersion, RollbackOutcome, SelfTestProbe,
    ServiceUpdateHost, UpdateError, UpdateHost, UpdatePlan, UpdateStatus,
};
use adpi_service::FakeControl;
use serde_json::json;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("adpi-rollback-{tag}-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

fn old_version() -> ReleaseVersion {
    ReleaseVersion::new(0, 1, 0)
}

fn new_version() -> ReleaseVersion {
    ReleaseVersion::new(0, 2, 0)
}

struct Probe {
    fail: bool,
}

impl SelfTestProbe for Probe {
    fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        if self.fail {
            return Err(UpdateError::Host(
                "self-test rejected the new version".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Готовит install root с предыдущей версией и staging с новой.
fn prepare(tag: &str, staged_body: &[u8], staged_version: ReleaseVersion) -> (PathBuf, PathBuf) {
    let root = temp_dir(tag);
    fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();

    let staging = temp_dir(&format!("{tag}-staging"));
    fs::write(staging.join("adpi-service.exe"), staged_body).unwrap();
    fs::write(
        staging.join("staged.json"),
        json!({
            "version": staged_version.to_string(),
            "channel": "stable",
            "assets": [{ "name": "adpi-service.exe", "sha256": sha256(staged_body).to_string() }]
        })
        .to_string(),
    )
    .unwrap();
    (root, staging)
}

fn installed_version(root: &Path) -> ReleaseVersion {
    InstallRoot::new(root)
        .installed_state()
        .unwrap()
        .expect("install state must exist")
        .version
}

#[test]
fn self_test_failure_restores_previous_version() {
    let (root, staging) = prepare("self-test", b"new-exe", new_version());
    let mut host = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: true },
    );
    host.start_service().unwrap();

    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RolledBack);
    assert_eq!(report.previous_version, old_version());
    assert_eq!(report.installed_version, old_version());
    assert!(matches!(
        report.rollback,
        RollbackOutcome::Restored { version, .. } if version == old_version()
    ));
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    assert_eq!(
        host.control().calls(),
        vec!["start", "stop", "start", "stop", "start"]
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_failure_rolls_back_without_starting_new_version() {
    let (root, staging) = prepare("install", b"new-exe", new_version());
    // Повреждаем staged asset после записи manifest: install обязан отказаться.
    fs::write(staging.join("adpi-service.exe"), b"tampered-exe").unwrap();

    let mut host = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );

    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RolledBack);
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    assert_eq!(host.control().calls(), vec!["start"]);

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

struct RestoreFailureHost {
    calls: Vec<&'static str>,
}

impl UpdateHost for RestoreFailureHost {
    fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
        self.calls.push("enter_maintenance");
        Ok(())
    }

    fn stop_service(&mut self) -> Result<(), UpdateError> {
        self.calls.push("stop");
        Ok(())
    }

    fn install_release(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.calls.push("install");
        Ok(())
    }

    fn start_service(&mut self) -> Result<(), UpdateError> {
        self.calls.push("start");
        Ok(())
    }

    fn self_test(&mut self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        self.calls.push("self_test");
        Err(UpdateError::Host("self-test failed".to_owned()))
    }

    fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.calls.push("restore");
        Err(UpdateError::Host("backup is unreadable".to_owned()))
    }

    fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
        self.calls.push("leave_maintenance");
        Ok(())
    }
}

#[test]
fn failed_rollback_is_reported_instead_of_hidden() {
    let staging = temp_dir("failed-rollback");
    let mut host = RestoreFailureHost { calls: Vec::new() };
    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RollbackFailed);
    assert_eq!(report.installed_version, new_version());
    assert!(matches!(report.rollback, RollbackOutcome::Failed { .. }));
    assert_eq!(
        host.calls,
        vec![
            "enter_maintenance",
            "stop",
            "install",
            "start",
            "self_test",
            "stop",
            "restore"
        ]
    );
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_and_restore_keep_previous_files_and_state() {
    let root = temp_dir("files");
    fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();
    fs::write(
        root.join("install.json"),
        json!({ "version": "0.1.0", "channel": "stable" }).to_string(),
    )
    .unwrap();

    let staging = temp_dir("files-staging");
    fs::write(staging.join("adpi-service.exe"), b"new-exe").unwrap();
    fs::write(staging.join("strategies.toml"), b"version = 1\n").unwrap();
    let assets = [
        ("adpi-service.exe", b"new-exe".to_vec()),
        ("strategies.toml", b"version = 1\n".to_vec()),
    ];
    let records: Vec<serde_json::Value> = assets
        .iter()
        .map(|(name, body)| json!({ "name": name, "sha256": sha256(body).to_string() }))
        .collect();
    fs::write(
        staging.join("staged.json"),
        json!({ "version": "0.2.0", "channel": "stable", "assets": records }).to_string(),
    )
    .unwrap();

    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();

    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");
    assert!(root.join("strategies.toml").is_file());
    assert_eq!(installed_version(&root), new_version());

    installer.restore().unwrap();
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert!(!root.join("strategies.toml").exists());
    assert_eq!(installed_version(&root), old_version());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn installer_rejects_forbidden_staged_file() {
    let root = temp_dir("forbidden-root");
    fs::write(root.join("adpi-service.exe"), b"old-exe").unwrap();

    let staging = temp_dir("forbidden-staging");
    let driver = b"driver".to_vec();
    fs::write(staging.join("WinDivert64.sys"), &driver).unwrap();
    fs::write(
        staging.join("staged.json"),
        json!({
            "version": "0.2.0",
            "channel": "stable",
            "assets": [{ "name": "WinDivert64.sys", "sha256": sha256(&driver).to_string() }]
        })
        .to_string(),
    )
    .unwrap();

    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::ForbiddenAsset { name, .. } if name == "WinDivert64.sys"),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert!(!root.join(".update-backup").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn installer_rejects_staged_version_mismatch() {
    let (root, staging) = prepare("version-mismatch", b"new-exe", new_version());
    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let mut installer = InstallRoot::new(&root);

    fs::write(
        staging.join("staged.json"),
        json!({
            "version": "0.3.0",
            "channel": "stable",
            "assets": [{ "name": "adpi-service.exe", "sha256": sha256(b"new-exe").to_string() }]
        })
        .to_string(),
    )
    .unwrap();

    let error = installer.install(&plan).unwrap_err();
    assert!(
        matches!(&error, UpdateError::StagedVersionMismatch { .. }),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn installer_rejects_unrecorded_staged_file() {
    let (root, staging) = prepare("unrecorded", b"new-exe", new_version());
    fs::write(staging.join("extra.toml"), b"version = 1\n").unwrap();

    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::UnrecordedAsset(name) if name == "extra.toml"),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}
