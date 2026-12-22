//! Тесты отката и файлового installer внутри временного install root.
//!
//! Реальная установка AdaptiveDPI не затрагивается: каждый тест работает в
//! собственном временном каталоге.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_service::update::{
    apply_update, sha256, InstallFault, InstallRoot, ReleaseVersion, RollbackOutcome,
    SelfTestProbe, ServiceUpdateHost, Sha256Digest, UpdateError, UpdateHost, UpdatePlan,
    UpdateStatus, UPDATE_LOCK_FILE,
};
use adpi_service::FakeControl;
use serde_json::json;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[test]
fn preparation_recovery_verifies_and_restores_original_service_state() {
    let (root, staging) = prepare("recover-preparation", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut first = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    first.prepare(&plan).unwrap();
    first.begin_update(&plan).unwrap();
    drop(first);
    let mut recovery = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    recovery.recover_interrupted_update().unwrap();
    assert!(recovery.control().calls().contains(&"start"));
    assert!(recovery.control().calls().contains(&"stop"));
    assert!(!root
        .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE)
        .exists());
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    drop(recovery);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn preparation_recovery_limits_retries_and_preserves_intent() {
    let (root, staging) = prepare("recover-retries", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut first = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: true },
    );
    first.prepare(&plan).unwrap();
    first.begin_update(&plan).unwrap();
    drop(first);
    for _ in 0..3 {
        let mut recovery = ServiceUpdateHost::new(
            FakeControl::new(),
            InstallRoot::new(&root),
            RejectAllVersions,
        );
        assert!(recovery.recover_interrupted_update().is_err());
        assert!(recovery.control().calls().contains(&"stop"));
    }
    let mut exhausted = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    assert!(exhausted.recover_interrupted_update().is_err());
    assert!(!exhausted.control().calls().contains(&"start"));
    assert!(root
        .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE)
        .is_file());
    drop(exhausted);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn update_refuses_a_paused_service_before_creating_intent() {
    use adpi_service::{ServiceControl, ServiceError, ServiceState};

    struct Paused;
    impl ServiceControl for Paused {
        fn start(&mut self) -> Result<(), ServiceError> {
            panic!("start must not be called")
        }
        fn stop(&mut self) -> Result<(), ServiceError> {
            panic!("stop must not be called")
        }
        fn shutdown(&mut self) -> Result<(), ServiceError> {
            panic!("shutdown must not be called")
        }
        fn query_state(&mut self) -> Result<ServiceState, ServiceError> {
            Ok(ServiceState::Paused)
        }
    }

    let (root, staging) = prepare("paused-before-update", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut host = ServiceUpdateHost::new(Paused, InstallRoot::new(&root), Probe { fail: false });
    let error = apply_update(&mut host, &plan).unwrap_err();
    assert!(error.to_string().contains("paused service"));
    assert!(!root
        .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE)
        .exists());
    drop(host);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn update_refuses_a_running_version_that_disagrees_with_the_record() {
    let (root, staging) = prepare("running-version-conflict", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    struct WrongVersion;
    impl SelfTestProbe for WrongVersion {
        fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
            Err(UpdateError::Host(
                "running build disagrees with install record".into(),
            ))
        }
    }
    let mut host = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        WrongVersion,
    );
    let error = apply_update(&mut host, &plan).unwrap_err();
    assert!(error
        .to_string()
        .contains("running build disagrees with install record"));
    assert!(!host.control().calls().contains(&"stop"));
    assert!(!root
        .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE)
        .exists());
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    drop(host);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn update_never_stops_a_service_that_started_after_preparation() {
    use adpi_service::{ServiceControl, ServiceError, ServiceState};

    struct StartsConcurrently(bool);
    impl ServiceControl for StartsConcurrently {
        fn start(&mut self) -> Result<(), ServiceError> {
            panic!("start must not be called")
        }
        fn stop(&mut self) -> Result<(), ServiceError> {
            panic!("unverified service must not be stopped")
        }
        fn shutdown(&mut self) -> Result<(), ServiceError> {
            panic!("shutdown must not be called")
        }
        fn query_state(&mut self) -> Result<ServiceState, ServiceError> {
            Ok(if std::mem::replace(&mut self.0, true) {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            })
        }
    }

    let (root, staging) = prepare("started-after-intent", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut host = ServiceUpdateHost::new(
        StartsConcurrently(false),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    let error = apply_update(&mut host, &plan).unwrap_err();
    assert!(error
        .to_string()
        .contains("service started after preparation"));
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    drop(host);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn preparation_recovery_refuses_even_an_incomplete_backup() {
    let (root, staging) = prepare("recover-backup", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut first = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    first.prepare(&plan).unwrap();
    first.begin_update(&plan).unwrap();
    drop(first);
    fs::create_dir_all(root.join(".update-backup/0.2.0")).unwrap();
    let mut recovery = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    assert!(recovery.recover_interrupted_update().is_err());
    assert!(!recovery.control().calls().contains(&"stop"));
    assert!(!recovery.control().calls().contains(&"start"));
    drop(recovery);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn preparation_recovery_refuses_a_lost_backup_after_files_changed() {
    let (root, staging) = prepare("recover-missing-after-apply", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let original_record = fs::read(root.join("install.json")).unwrap();
    let mut update = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    update.prepare(&plan).unwrap();
    update.begin_update(&plan).unwrap();
    update.install_release(&plan).unwrap();
    drop(update);

    // Reproduce an inconsistent disk after losing backup and version metadata.
    fs::remove_dir_all(root.join(".update-backup")).unwrap();
    fs::write(root.join("install.json"), original_record).unwrap();
    let mut recovery = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    assert!(recovery.recover_interrupted_update().is_err());
    assert!(!recovery.control().calls().contains(&"start"));
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");
    drop(recovery);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn interrupted_backup_is_pending_and_never_reused() {
    let (root, staging) = prepare("backup-interrupted", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut installer = InstallRoot::new(&root);
    installer.inject_fault(InstallFault::BackupAsset("adpi-service.exe".to_owned()));
    assert!(installer.install(&plan).is_err());
    drop(installer);
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    let mut next = InstallRoot::new(&root);
    assert!(matches!(
        next.install(&plan),
        Err(UpdateError::PendingRollback { .. })
    ));
    drop(next);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn abandoned_lifecycle_blocks_even_an_up_to_date_plan() {
    let (root, staging) = prepare("lifecycle-interrupted", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut host = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    host.prepare(&plan).unwrap();
    host.begin_update(&plan).unwrap();
    let intent = root.join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
    let document: serde_json::Value = serde_json::from_slice(&fs::read(&intent).unwrap()).unwrap();
    assert_eq!(document["original_service_state"], "running");
    assert_eq!(document["current"], json!("0.1.0"));
    assert_eq!(document["target"], json!("0.2.0"));
    assert!(!host.control().calls().contains(&"stop"));
    drop(host);

    let mut next = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    let current = UpdatePlan::new(old_version(), old_version(), &staging).unwrap();
    assert!(
        matches!(apply_update(&mut next, &current), Err(UpdateError::Host(message))
        if message.contains("interrupted update lifecycle"))
    );
    assert!(intent.is_file());
    drop(next);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn interrupted_install_remains_pending_until_commit() {
    let (root, staging) = prepare("interrupted", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();
    drop(installer);
    let mut next = InstallRoot::new(&root);
    assert!(matches!(
        next.ensure_no_pending_rollback(),
        Err(UpdateError::PendingRollback { .. })
    ));
    assert!(matches!(
        next.install(&plan),
        Err(UpdateError::PendingRollback { .. })
    ));
    assert!(root.join(".update-backup/0.2.0/recovery.json").is_file());
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn conflicting_managed_and_legacy_versions_are_rejected() {
    let base = temp_dir("conflicting-records");
    let root = base.join("programs/AdaptiveDPI");
    let data = base.join("data/AdaptiveDPI");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::write(
        root.join("install.json"),
        br#"{"version":"0.2.0","channel":"stable"}"#,
    )
    .unwrap();
    fs::write(
        data.join("install.json"),
        serde_json::to_vec(&json!({
            "schema_version": adpi_win::installer::INSTALL_RECORD_SCHEMA_VERSION,
            "product_version": "0.1.0",
            "service_name": "AdaptiveDPI",
            "install_id": "test-install",
            "install_root": root,
            "data_root": data
        }))
        .unwrap(),
    )
    .unwrap();
    let installer = InstallRoot::new(&root).with_data_root(&data);
    assert!(
        matches!(installer.effective_installed_version(), Err(UpdateError::Host(message)) if message.contains("conflicting installed versions"))
    );
    let _ = fs::remove_dir_all(base);
}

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
    fn self_test(&self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        if self.fail && *version == new_version() {
            return Err(UpdateError::Host(
                "self-test rejected the new version".to_owned(),
            ));
        }
        Ok(())
    }
}

struct RejectAllVersions;

impl SelfTestProbe for RejectAllVersions {
    fn confirm_running_version(&self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        assert_eq!(*version, old_version());
        Ok(())
    }
    fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        Err(UpdateError::Host("service readiness failed".to_owned()))
    }
}

#[test]
fn failed_restored_self_test_keeps_recovery_marker() {
    let (root, staging) = prepare("rollback-self-test", b"new-exe", new_version());
    let mut host = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        RejectAllVersions,
    );
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let report = apply_update(&mut host, &plan).unwrap();
    assert_eq!(report.status, UpdateStatus::RollbackFailed);
    assert!(matches!(
        host.installer().ensure_no_pending_rollback(),
        Err(UpdateError::PendingRollback { .. })
    ));
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    drop(host);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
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

/// План с digest-ами, проверенными в этом процессе (единственный trust root).
fn plan_for(staging: &Path, assets: &[(&str, &[u8])]) -> UpdatePlan {
    let verified: BTreeMap<String, Sha256Digest> = assets
        .iter()
        .map(|(name, body)| ((*name).to_owned(), sha256(body)))
        .collect();
    UpdatePlan::with_verified(
        old_version(),
        new_version(),
        staging.to_path_buf(),
        verified,
    )
    .unwrap()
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

    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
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
    assert!(!root
        .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE)
        .exists());
    assert_eq!(
        host.control().calls(),
        vec!["start", "stop", "start", "stop", "start"]
    );

    // Lock держится через self-test и откат и снимается только RAII.
    assert!(root.join(UPDATE_LOCK_FILE).is_file());
    drop(host);
    assert!(!root.join(UPDATE_LOCK_FILE).exists());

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

    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RolledBack);
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    // Exactly one start verifies the restored version, then the service
    // returns to its original stopped state.
    assert_eq!(host.control().calls(), vec!["start", "stop"]);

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

struct RollbackStopFailureHost {
    stops: usize,
    restored: bool,
}

impl UpdateHost for RollbackStopFailureHost {
    fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }

    fn stop_service(&mut self) -> Result<(), UpdateError> {
        self.stops += 1;
        if self.stops > 1 {
            return Err(UpdateError::Host(
                "SCM refused the rollback stop".to_owned(),
            ));
        }
        Ok(())
    }

    fn install_release(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        Ok(())
    }

    fn start_service(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }

    fn self_test(&mut self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        Err(UpdateError::Host("self-test failed".to_owned()))
    }

    fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.restored = true;
        Ok(())
    }

    fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }
}

#[test]
fn refused_rollback_stop_is_reported_as_rollback_failed() {
    let staging = temp_dir("rollback-stop");
    let mut host = RollbackStopFailureHost {
        stops: 0,
        restored: false,
    };
    let plan = UpdatePlan::new(old_version(), new_version(), staging.clone()).unwrap();

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RollbackFailed);
    assert_eq!(report.installed_version, new_version());
    assert!(
        !host.restored,
        "restore must not run while the service is active"
    );
    match report.rollback {
        RollbackOutcome::Failed { error, .. } => {
            assert!(error.contains("did not stop"), "unexpected detail: {error}");
        }
        other => panic!("a running service was reported as rolled back: {other:?}"),
    }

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
    let assets: &[(&str, &[u8])] = &[
        ("adpi-service.exe", b"new-exe"),
        ("strategies.toml", b"version = 1\n"),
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

    let plan = plan_for(&staging, assets);
    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();

    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");
    assert!(root.join("strategies.toml").is_file());
    assert_eq!(installed_version(&root), new_version());

    installer.restore().unwrap();
    // The backup must remain available until the restored service is verified.
    assert!(installer.has_backup());
    installer.commit().unwrap();
    assert!(!installer.has_backup());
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
    let driver: &[u8] = b"driver";
    fs::write(staging.join("WinDivert64.sys"), driver).unwrap();
    fs::write(
        staging.join("staged.json"),
        json!({
            "version": "0.2.0",
            "channel": "stable",
            "assets": [{ "name": "WinDivert64.sys", "sha256": sha256(driver).to_string() }]
        })
        .to_string(),
    )
    .unwrap();

    let plan = plan_for(&staging, &[("WinDivert64.sys", driver)]);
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
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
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

    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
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

#[test]
fn concurrent_install_fails_closed_and_keeps_root_untouched() {
    let (root, staging) = prepare("lock", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let mut first = InstallRoot::new(&root);
    first.acquire_update_lock().unwrap();
    assert!(root.join(UPDATE_LOCK_FILE).is_file());

    let mut second = InstallRoot::new(&root);
    let error = second.install(&plan).unwrap_err();
    assert!(
        matches!(&error, UpdateError::UpdateBusy { .. }),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert!(!root.join(".update-backup").exists());

    drop(first);
    assert!(!root.join(UPDATE_LOCK_FILE).exists());

    let mut third = InstallRoot::new(&root);
    third.install(&plan).unwrap();
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_holds_the_lock_until_the_installer_is_dropped() {
    let (root, staging) = prepare("lock-held", b"new-exe", new_version());
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let mut installer = InstallRoot::new(&root);
    installer.install(&plan).unwrap();
    assert!(root.join(UPDATE_LOCK_FILE).is_file());

    let mut other = InstallRoot::new(&root);
    assert!(matches!(
        other.install(&plan),
        Err(UpdateError::UpdateBusy { .. })
    ));

    installer.commit().unwrap();
    drop(installer);
    assert!(!root.join(UPDATE_LOCK_FILE).exists());
    // The retry is admitted by the released lock but must notice that the root
    // already records the plan's target version.
    assert!(matches!(
        other.install(&plan),
        Err(UpdateError::StaleInstallState { .. })
    ));

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_rejects_corrupt_previous_install_state() {
    let (root, staging) = prepare("corrupt-state", b"new-exe", new_version());
    fs::write(root.join("install.json"), b"not-json").unwrap();

    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Parse(message) if message.contains("install state")),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert!(!root.join(".update-backup").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn install_fails_closed_when_previous_install_state_is_unreadable() {
    let (root, staging) = prepare("unreadable-state", b"new-exe", new_version());
    fs::remove_file(root.join("install.json")).unwrap();
    fs::create_dir(root.join("install.json")).unwrap();

    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);
    let mut installer = InstallRoot::new(&root);
    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Io { .. }),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert!(!root.join(".update-backup").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

fn is_empty_dir(path: &Path) -> bool {
    match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => true,
    }
}

#[test]
fn committed_update_removes_the_rollback_backup() {
    let (root, staging) = prepare("commit-backup", b"new-exe", new_version());
    let mut host = ServiceUpdateHost::new(
        FakeControl::new(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::Installed);
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");
    assert!(
        is_empty_dir(&root.join(".update-backup")),
        "the rollback backup survived a committed update"
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn running_service_is_stopped_through_scm_before_files_are_replaced() {
    let (root, staging) = prepare("scm-running", b"new-exe", new_version());
    // The SCM already reports a running service when the update starts; the
    // host's local state was "stopped" until it queried the real state.
    let mut host = ServiceUpdateHost::new(
        FakeControl::running(),
        InstallRoot::new(&root),
        Probe { fail: false },
    );
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::Installed);
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"new-exe");
    assert!(
        host.control().calls().contains(&"stop"),
        "SCM stop was never requested: {:?}",
        host.control().calls()
    );
    assert!(
        host.control().queries() >= 2,
        "the real state was queried {} time(s)",
        host.control().queries()
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn ineffective_scm_stop_aborts_before_files_are_replaced() {
    let (root, staging) = prepare("scm-stuck", b"new-exe", new_version());
    let mut control = FakeControl::running();
    control.stop_is_ineffective();
    let mut host = ServiceUpdateHost::new(control, InstallRoot::new(&root), Probe { fail: false });
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let error = apply_update(&mut host, &plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Host(message) if message.contains("after stop")),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    assert!(host.control().calls().contains(&"stop"));
    assert!(!root.join(".update-backup").join("0.2.0").exists());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn unavailable_scm_state_fails_closed() {
    let (root, staging) = prepare("scm-unavailable", b"new-exe", new_version());
    let mut control = FakeControl::new();
    control.fail_next("query");
    let mut host = ServiceUpdateHost::new(control, InstallRoot::new(&root), Probe { fail: false });
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let error = apply_update(&mut host, &plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Host(message) if message.contains("query")),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn write_and_restore_failure_reports_rollback_failed_and_keeps_the_backup() {
    let (root, staging) = prepare("write-restore", b"new-exe", new_version());
    let mut installer = InstallRoot::new(&root);
    installer.inject_fault(InstallFault::WriteAsset("adpi-service.exe".to_owned()));
    installer.inject_fault(InstallFault::RestoreAsset("adpi-service.exe".to_owned()));
    installer.inject_fault(InstallFault::RestoreAsset("adpi-service.exe".to_owned()));
    let mut host = ServiceUpdateHost::new(FakeControl::running(), installer, Probe { fail: false });
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let report = apply_update(&mut host, &plan).unwrap();

    assert_eq!(report.status, UpdateStatus::RollbackFailed);
    assert_eq!(report.installed_version, new_version());
    assert!(matches!(report.rollback, RollbackOutcome::Failed { .. }));
    // The failed restore must keep its evidence instead of silently dropping
    // the only copy of the previous version.
    assert_eq!(
        fs::read(
            root.join(".update-backup")
                .join("0.2.0")
                .join("adpi-service.exe")
        )
        .unwrap(),
        b"old-exe"
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn internal_restore_failure_preserves_the_backup_for_a_retry() {
    let (root, staging) = prepare("restore-retry", b"new-exe", new_version());
    let mut installer = InstallRoot::new(&root);
    installer.inject_fault(InstallFault::WriteAsset("adpi-service.exe".to_owned()));
    installer.inject_fault(InstallFault::RestoreAsset("adpi-service.exe".to_owned()));
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let error = installer.install(&plan).unwrap_err();
    assert!(
        matches!(&error, UpdateError::RestoreFailed { .. }),
        "unexpected error: {error}"
    );
    assert!(installer.has_backup(), "the rollback backup was discarded");

    installer.restore().unwrap();
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    assert!(installer.has_backup());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}

#[test]
fn write_failure_with_successful_internal_restore_keeps_the_root_intact() {
    let (root, staging) = prepare("write-restore-ok", b"new-exe", new_version());
    let mut installer = InstallRoot::new(&root);
    installer.inject_fault(InstallFault::WriteAsset("adpi-service.exe".to_owned()));
    let plan = plan_for(&staging, &[("adpi-service.exe", b"new-exe")]);

    let error = installer.install(&plan).unwrap_err();

    assert!(
        matches!(&error, UpdateError::Io { .. }),
        "unexpected error: {error}"
    );
    assert!(installer.has_backup(), "unverified backup must be retained");
    assert_eq!(fs::read(root.join("adpi-service.exe")).unwrap(), b"old-exe");
    assert_eq!(installed_version(&root), old_version());
    assert!(root
        .join(".update-backup")
        .join("0.2.0")
        .join(".rollback-pending")
        .is_file());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(staging);
}
