//! Filesystem behaviour of the atomic configuration store.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use adpi_config::{
    ConfigBundle, ConfigError, ConfigStore, FileConfigStore, ValidationCode, ACTIVE_FILE_NAME,
};
use adpi_core::ConfigStore as CoreConfigStore;
use adpi_model::ConfigVersion;

const SERVICE: &str = r#"version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
ports = [80, 443]

[queue]
capacity = 1024
batch_size = 32
max_wait_micros = 2000

[limits]
start_mode = "demand"
auto_switch = false
max_switches_per_domain_per_hour = 6
min_dwell_seconds = 60
handshake_budget_micros = 5000

[limits.updates]
mode = "automatic"
source = "github_releases"

[breaker]
failures = 3
window_seconds = 60
cooldown_seconds = 60
"#;

const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "adpi-config-{}-{name}-{sequence}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale test directory");
        }
        fs::create_dir_all(&path).expect("create test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_sources(dir: &Path) {
    fs::write(dir.join("service.toml"), SERVICE).expect("write service.toml");
    fs::write(dir.join("domains.toml"), DOMAINS).expect("write domains.toml");
    fs::write(dir.join("strategies.toml"), STRATEGIES).expect("write strategies.toml");
}

fn open(dir: &TestDir) -> FileConfigStore {
    write_sources(dir.path());
    FileConfigStore::open(dir.path()).expect("store opens valid sources")
}

fn changed(bundle: &ConfigBundle) -> ConfigBundle {
    let mut candidate = bundle.clone();
    candidate.service.limits.max_switches_per_domain_per_hour = 5;
    candidate
}

fn invalid(bundle: &ConfigBundle) -> ConfigBundle {
    let mut candidate = bundle.clone();
    candidate.service.breaker.failures = 0;
    candidate
}

fn temp_files(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read config directory")
        .map(|entry| entry.expect("directory entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

#[test]
fn open_loads_sources_at_initial_version() {
    let dir = TestDir::new("open");
    let store = open(&dir);

    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert_eq!(store.current().service.version, 1);
    assert!(
        !dir.path().join(ACTIVE_FILE_NAME).exists(),
        "opening sources must not create an active snapshot"
    );
}

#[test]
fn invalid_candidate_never_activates() {
    let dir = TestDir::new("invalid");
    let store = open(&dir);
    let initial = store.current().as_ref().clone();

    let candidate = invalid(&initial);
    assert!(store.validate(&candidate).is_err());
    assert!(matches!(
        store.apply(candidate),
        Err(ConfigError::Validation(_))
    ));

    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert_eq!(store.current().as_ref(), &initial);
    assert!(!dir.path().join(ACTIVE_FILE_NAME).exists());
}

#[test]
fn apply_activates_and_persists_a_new_version() {
    let dir = TestDir::new("apply");
    let store = open(&dir);
    let candidate = changed(store.current().as_ref());

    let report = store
        .apply(candidate.clone())
        .expect("valid candidate applies");
    assert_eq!(report.old_version, ConfigVersion::INITIAL);
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert!(report.warnings.is_empty());
    assert_eq!(store.current_version(), ConfigVersion::new(2));
    assert_eq!(store.current().as_ref(), &candidate);
    assert!(dir.path().join(ACTIVE_FILE_NAME).is_file());

    drop(store);
    let reopened = FileConfigStore::open(dir.path()).expect("persisted snapshot reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(2));
    assert_eq!(reopened.current().as_ref(), &candidate);
}

#[test]
fn second_distinct_apply_replaces_the_snapshot() {
    let dir = TestDir::new("replace");
    let store = open(&dir);

    let mut first = changed(store.current().as_ref());
    first.service.limits.max_switches_per_domain_per_hour = 4;
    store.apply(first.clone()).expect("first apply");

    let mut second = first.clone();
    second.service.queue.capacity = 2048;
    let report = store.apply(second.clone()).expect("second apply");

    assert_eq!(report.old_version, ConfigVersion::new(2));
    assert_eq!(report.new_version, ConfigVersion::new(3));
    assert_eq!(store.current_version(), ConfigVersion::new(3));
    assert_eq!(store.current().as_ref(), &second);

    drop(store);
    let reopened = FileConfigStore::open(dir.path()).expect("replaced snapshot reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(3));
    assert_eq!(reopened.current().as_ref(), &second);
}

#[test]
fn last_known_good_survives_an_invalid_reload() {
    let dir = TestDir::new("last-good");
    let store = open(&dir);
    let good = changed(store.current().as_ref());
    store.apply(good.clone()).expect("good candidate applies");

    let rejected = invalid(&good);
    assert!(matches!(
        store.apply(rejected),
        Err(ConfigError::Validation(_))
    ));
    assert_eq!(store.current_version(), ConfigVersion::new(2));
    assert_eq!(store.current().as_ref(), &good);

    drop(store);
    let reopened = FileConfigStore::open(dir.path()).expect("last known good reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(2));
    assert_eq!(reopened.current().as_ref(), &good);
}

#[test]
fn repeated_apply_is_idempotent() {
    let dir = TestDir::new("idempotent");
    let store = open(&dir);
    let candidate = changed(store.current().as_ref());

    store.apply(candidate.clone()).expect("first apply");
    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    let bytes_before = fs::read(&active_path).expect("read active snapshot");

    let report = store.apply(candidate).expect("second apply");
    assert_eq!(report.old_version, ConfigVersion::new(2));
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert_eq!(store.current_version(), ConfigVersion::new(2));
    assert_eq!(
        fs::read(&active_path).expect("read active snapshot after replay"),
        bytes_before,
        "idempotent apply must not rewrite the active snapshot"
    );
}

#[test]
fn failed_atomic_write_keeps_the_previous_config() {
    let dir = TestDir::new("failed-write");
    let store = open(&dir);
    let initial = store.current().as_ref().clone();

    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    fs::create_dir(&active_path).expect("occupy the snapshot path with a directory");
    fs::write(active_path.join("blocker"), b"x").expect("make the directory non-empty");

    let candidate = changed(&initial);
    let error = store
        .apply(candidate)
        .expect_err("rename onto a directory must fail");
    assert!(matches!(error, ConfigError::Io { .. }), "got {error}");

    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert_eq!(store.current().as_ref(), &initial);
    assert!(
        temp_files(dir.path()).is_empty(),
        "failed apply must remove its temporary file"
    );

    fs::remove_dir_all(&active_path).expect("clear the snapshot path");
    let report = store
        .apply(changed(&initial))
        .expect("apply after recovery");
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert!(active_path.is_file());
}

#[test]
fn validation_reports_issue_codes_without_touching_the_store() {
    let dir = TestDir::new("validate-only");
    let store = open(&dir);
    let error = store
        .validate(&invalid(store.current().as_ref()))
        .expect_err("invalid candidate");

    assert!(error
        .issues()
        .iter()
        .any(|issue| issue.code() == ValidationCode::ThresholdOutOfRange));
    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert!(!dir.path().join(ACTIVE_FILE_NAME).exists());
}
