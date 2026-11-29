//! File-backed configuration behaviour of the production `ServiceApp`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use adpi_config::{FileConfigStore, SystemClock};
use adpi_ipc::{Command, ConfigCommand, DomainCommand, Request, PROTOCOL_VERSION};
use adpi_service::app::dispatch;
use adpi_service::ServiceApp;
use adpi_win::doctor::{ConfigCheck, DoctorReport};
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
fn startup_store_loads_canonical_domain_patterns() {
    let directory = TestDir::new("startup");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let listed = dispatch(&app, &request(1, Command::Domains(DomainCommand::List)))
        .result
        .expect("domains list succeeds");

    assert_eq!(listed["domains"], json!(["*.example.com", "discord.com"]));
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
    assert_eq!(listed["domains"], json!(["*.example.net", "youtube.com"]));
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
    assert_eq!(listed["domains"], json!(["*.example.com", "discord.com"]));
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
fn doctor_reports_a_connected_config_store_as_valid() {
    let directory = TestDir::new("doctor");
    let app = ServiceApp::new(None).with_config_store(directory.store("active", INITIAL_DOMAINS));

    let doctor = dispatch(&app, &request(8, Command::Doctor))
        .result
        .expect("doctor succeeds");
    let report: DoctorReport = serde_json::from_value(doctor).expect("doctor report shape");

    assert_eq!(report.config, ConfigCheck::Valid);
}
