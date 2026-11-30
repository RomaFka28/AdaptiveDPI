//! File-backed configuration behaviour of the production `ServiceApp`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use adpi_config::{FileConfigStore, SystemClock};
use adpi_ipc::{Command, ConfigCommand, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_service::app::dispatch;
use adpi_service::{DataPathOwner, DataPathStatus, ServiceApp};
use adpi_win::doctor::{ConfigCheck, DoctorReport};
use adpi_win::CloseOutcome;
use serde_json::{json, Value};

const SERVICE: &str = "version = 1\n";

const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const INITIAL_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "Discord.COM."
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.Example.COM."
action = "exclude"
"#;

const APPLIED_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "YouTube.COM."
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.Example.NET."
action = "exclude"
"#;

const INVALID_DOMAINS: &str = "version = 1\n";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "adpi-service-config-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn sources(&self, name: &str, domains: &str) -> PathBuf {
        let directory = self.0.join(name);
        fs::create_dir_all(&directory).expect("create configuration directory");
        fs::write(directory.join("service.toml"), SERVICE).expect("write service config");
        fs::write(directory.join("domains.toml"), domains).expect("write domains config");
        fs::write(directory.join("strategies.toml"), STRATEGIES).expect("write strategies config");
        directory
    }

    fn store(&self, name: &str, domains: &str) -> Arc<FileConfigStore> {
        let directory = self.sources(name, domains);
        Arc::new(
            FileConfigStore::open(directory, Arc::new(SystemClock::new()))
                .expect("open valid configuration store"),
        )
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(id: u64, command: Command) -> Request {
    Request {
        version: PROTOCOL_VERSION,
        request_id: id,
        command,
    }
}

/// Always-open control surface for snapshot/version tests.
struct OpenStatus;

impl DataPathStatus for OpenStatus {
    fn is_failed(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        true
    }

    fn is_paused(&self) -> bool {
        false
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        None
    }

    fn pause(&self) -> Result<(), String> {
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        CloseOutcome::Closed
    }
}

/// Owner with no packet thread; version tests only need an attached snapshot.
struct OpenOwner;

impl DataPathOwner for OpenOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(OpenStatus)
    }

    fn stop(&mut self) {}
}

/// Control surface that reports rules the active policy left direct.
struct SkippedStatus {
    skipped_rules: Vec<String>,
}

impl DataPathStatus for SkippedStatus {
    fn is_failed(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        true
    }

    fn is_paused(&self) -> bool {
        false
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        None
    }

    fn pause(&self) -> Result<(), String> {
        Ok(())
    }

    fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    fn close(&self) -> CloseOutcome {
        CloseOutcome::Closed
    }

    fn skipped_rules(&self) -> Vec<String> {
        self.skipped_rules.clone()
    }
}

struct SkippedOwner {
    skipped_rules: Vec<String>,
}

impl DataPathOwner for SkippedOwner {
    fn status(&self) -> Arc<dyn DataPathStatus> {
        Arc::new(SkippedStatus {
            skipped_rules: self.skipped_rules.clone(),
        })
    }

    fn stop(&mut self) {}
}

fn apply(app: &ServiceApp, directory: &Path) -> Result<Value, adpi_ipc::ErrorPayload> {
    dispatch(
        app,
        &request(
            2,
            Command::Config(ConfigCommand::Apply(
                directory.to_string_lossy().into_owned(),
            )),
        ),
    )
    .result
}

#[test]
fn startup_store_omits_excluded_rules_from_the_domain_view() {
    let directory = TestDir::new("startup");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let listed = dispatch(&app, &request(1, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");

    assert_eq!(listed["domains"], json!(["discord.com"]));
    assert_eq!(listed["count"], json!(1));
    assert_eq!(listed["storage"], json!("config_store"));
    assert_eq!(listed["applied"], json!(false));
}

#[test]
fn valid_apply_increments_version_and_replaces_the_domain_view() {
    let directory = TestDir::new("valid-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", APPLIED_DOMAINS);

    let response = apply(&app, &candidate).expect("valid candidate applies");

    assert_eq!(
        response,
        json!({
            "scope": "control_plane",
            "old_version": 1,
            "new_version": 2,
            "warnings": [],
            "applied": false,
        })
    );
    let listed = dispatch(&app, &request(3, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["youtube.com"]));
    assert_eq!(listed["count"], json!(1));
    let status = dispatch(&app, &request(4, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(2));
}

#[test]
fn invalid_apply_keeps_the_active_version_and_domain_view() {
    let directory = TestDir::new("invalid-apply");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", INVALID_DOMAINS);

    let failure = apply(&app, &candidate).expect_err("invalid candidate is rejected");

    assert_eq!(failure.code, "invalid_config");
    let status = dispatch(&app, &request(5, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(1));
    let listed = dispatch(&app, &request(6, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["discord.com"]));
}

#[test]
fn file_backed_status_does_not_claim_traffic_is_applied() {
    let directory = TestDir::new("status");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    apply(&app, &candidate).expect("valid candidate applies");

    let status = dispatch(&app, &request(7, Command::Status))
        .result
        .expect("status succeeds");

    assert_eq!(status["pipeline"], json!("not_attached"));
    assert_eq!(status["windivert"], json!("not_loaded"));
    assert_eq!(status["applied"], json!(false));
    assert_eq!(status["config"], json!({ "storage": "file", "version": 2 }));
}

#[test]
fn attached_pipeline_reports_its_snapshot_version_not_a_new_store_version() {
    let directory = TestDir::new("snapshot-version");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    app.attach_owned_data_path(Box::new(OpenOwner))
        .expect("data path attaches");

    let initial = dispatch(&app, &request(20, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        initial["applied"],
        json!(true),
        "the snapshot and the store are the same version"
    );
    assert_eq!(initial["pipeline_version"], json!(1));
    assert_eq!(initial["config"]["version"], json!(1));

    let candidate = directory.sources("candidate", APPLIED_DOMAINS);
    let applied = apply(&app, &candidate).expect("valid candidate applies to the store");
    assert_eq!(applied["applied"], json!(false));
    assert_eq!(applied["snapshot_version"], json!(1));
    assert_eq!(applied["store_version"], json!(2));

    let status = dispatch(&app, &request(21, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status["applied"],
        json!(false),
        "the live snapshot still has the old config version"
    );
    assert_eq!(status["pipeline_version"], json!(1));
    assert_eq!(status["config"]["version"], json!(2));

    let listed = dispatch(&app, &request(22, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["youtube.com"]));
    assert_eq!(listed["applied"], json!(false));
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("snapshot"),
        "the reason must name the active policy snapshot: {listed}"
    );
}

#[test]
fn skipped_wildcard_rules_are_visible_and_mark_the_snapshot_partial() {
    let directory = TestDir::new("skipped-rules");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let skipped = "*.example.com: wildcard allow rules are not represented by the exact-domain selector; the affected traffic stays direct";
    app.attach_owned_data_path(Box::new(SkippedOwner {
        skipped_rules: vec![skipped.to_owned()],
    }))
    .expect("data path attaches");

    let status = dispatch(&app, &request(23, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status["applied"],
        json!(false),
        "a snapshot with skipped rules is not fully applied"
    );
    assert_eq!(status["pipeline_version"], json!(1));
    assert_eq!(status["skipped_rules"], json!([skipped]));

    let listed = dispatch(&app, &request(24, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["applied"], json!(false));
    assert_eq!(listed["skipped_rules"], json!([skipped]));
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("stay direct"),
        "the reason must say some rules stay direct: {listed}"
    );
    assert!(
        listed["reason"]
            .as_str()
            .expect("reason")
            .contains("wildcard"),
        "the reason must name the skipped rule: {listed}"
    );
}

#[test]
fn explicit_snapshot_version_drives_applied_and_can_be_replaced() {
    let directory = TestDir::new("explicit-version");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    app.attach_owned_data_path_with_version(Box::new(OpenOwner), Some(7))
        .expect("data path attaches with the bundle version");

    let status = dispatch(&app, &request(25, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["pipeline_version"], json!(7));
    assert_eq!(
        status["applied"],
        json!(false),
        "snapshot version 7 does not match store version 1"
    );

    assert!(app.record_policy_snapshot_version(Some(1)));
    let status = dispatch(&app, &request(26, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["pipeline_version"], json!(1));
    assert_eq!(status["applied"], json!(true));
}

#[test]
fn maintenance_mode_reports_applied_false() {
    let directory = TestDir::new("maintenance");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    app.attach_owned_data_path(Box::new(SkippedOwner {
        skipped_rules: vec!["*.example.com".to_owned()],
    }))
    .expect("data path attaches");
    app.service_start().expect("service starts");
    app.service_pause().expect("maintenance starts");

    let status = dispatch(&app, &request(27, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["paused"], json!(true));
    assert_eq!(
        status["applied"],
        json!(false),
        "maintenance direct mode must not claim the policy is applied"
    );

    let listed = dispatch(&app, &request(28, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["applied"], json!(false));
    let reason = listed["reason"].as_str().expect("reason");
    assert!(
        reason.contains("maintenance"),
        "the reason must name maintenance mode: {listed}"
    );
    assert!(
        reason.contains(". Skipped rules: *.example.com"),
        "the skipped-rule suffix must be separated from the paused reason: {listed}"
    );

    app.service_resume().expect("maintenance ends");
    let status = dispatch(&app, &request(29, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(
        status["applied"],
        json!(false),
        "the skipped rule still keeps the snapshot partial after resume"
    );
}

#[test]
fn config_apply_rejects_a_non_directory_path() {
    let directory = TestDir::new("non-directory");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let file = directory.0.join("candidate.toml");
    fs::write(&file, SERVICE).expect("write non-directory candidate");

    let failure = apply(&app, &file).expect_err("file path is rejected");

    assert_eq!(failure.code, "invalid_config");
    assert!(failure
        .message
        .to_ascii_lowercase()
        .contains("regular directory"));
    assert!(!failure
        .message
        .contains(&file.to_string_lossy().to_string()));
}

#[test]
fn missing_config_directory_is_unreadable_without_leaking_its_path() {
    let directory = TestDir::new("missing-directory");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let missing = directory.0.join("missing");

    let failure = apply(&app, &missing).expect_err("missing directory is rejected");

    assert_eq!(failure.code, "config_unreadable");
    assert!(!failure
        .message
        .contains(&missing.to_string_lossy().to_string()));
    let status = dispatch(&app, &request(13, Command::Status))
        .result
        .expect("status succeeds");
    assert_eq!(status["config"]["version"], json!(1));
}

#[test]
#[cfg(windows)]
fn config_apply_rejects_a_reparse_point_directory() {
    let directory = TestDir::new("reparse-point");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));
    let target = directory.sources("target", APPLIED_DOMAINS);
    let junction = directory.0.join("junction");
    let output = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .expect("create directory junction");
    assert!(
        output.status.success(),
        "mklink failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let failure = apply(&app, &junction).expect_err("reparse point is rejected");
    fs::remove_dir(&junction).expect("remove directory junction");

    assert_eq!(failure.code, "invalid_config");
    assert!(failure
        .message
        .to_ascii_lowercase()
        .contains("regular directory"));
    assert!(!failure
        .message
        .contains(&junction.to_string_lossy().to_string()));
}

#[test]
fn config_store_rejects_in_memory_domain_mutations() {
    let directory = TestDir::new("authoritative-domains");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    for command in [
        DomainCommand::Add("added.example.com".to_owned()),
        DomainCommand::Remove("discord.com".to_owned()),
    ] {
        let failure = dispatch(&app, &request(9, Command::Domains(command)))
            .result
            .expect_err("store-backed domain mutation is rejected");
        assert_eq!(failure.code, "config_store_authoritative");
        assert!(failure
            .message
            .to_ascii_lowercase()
            .contains("config apply"));
    }

    let listed = dispatch(&app, &request(10, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");
    assert_eq!(listed["domains"], json!(["discord.com"]));
}

#[test]
fn memory_only_domain_mutations_remain_available_without_a_store() {
    let app = ServiceApp::new(None);

    let added = dispatch(
        &app,
        &request(
            11,
            Command::Domains(DomainCommand::Add("Example.COM.".to_owned())),
        ),
    )
    .result
    .expect("in-memory add succeeds");
    assert_eq!(added["domains"], json!(["example.com"]));
    assert_eq!(added["storage"], json!("memory_only"));
    assert_eq!(added["applied"], json!(false));

    let removed = dispatch(
        &app,
        &request(
            12,
            Command::Domains(DomainCommand::Remove("example.com".to_owned())),
        ),
    )
    .result
    .expect("in-memory remove succeeds");
    assert_eq!(removed["domains"], json!([]));
    assert_eq!(removed["count"], json!(0));
    assert_eq!(removed["storage"], json!("memory_only"));
}

#[test]
fn doctor_reports_a_connected_config_store_as_valid() {
    let directory = TestDir::new("doctor");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let doctor = dispatch(&app, &request(8, Command::Doctor))
        .result
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(doctor).expect("doctor report shape");

    assert_eq!(report.config, ConfigCheck::Valid);
}
