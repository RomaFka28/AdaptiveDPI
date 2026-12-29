//! Filesystem behaviour of the atomic configuration store.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use adpi_config::{
    ConfigBundle, ConfigError, ConfigStore, FileConfigStore, SystemClock, ValidationCode,
    ACTIVE_FILE_NAME, LOCK_FILE_NAME,
};
use adpi_core::{Clock, ConfigStore as CoreConfigStore};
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

struct FakeClock {
    wall_ms: AtomicU64,
}

impl FakeClock {
    fn new(wall_ms: u64) -> Self {
        Self {
            wall_ms: AtomicU64::new(wall_ms),
        }
    }

    fn set(&self, wall_ms: u64) {
        self.wall_ms.store(wall_ms, Ordering::Relaxed);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.wall_ms.load(Ordering::Relaxed))
    }

    fn wall_clock_ms(&self) -> u64 {
        self.wall_ms.load(Ordering::Relaxed)
    }
}

struct BlockingClock {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
    first: AtomicBool,
}

impl Clock for BlockingClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn wall_clock_ms(&self) -> u64 {
        if self.first.swap(false, Ordering::SeqCst) {
            self.entered.wait();
            self.release.wait();
        }
        1_700_000_000_000
    }
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        // macOS /var is a symlink; the store rejects symlink traversal.
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let path = base.join(format!(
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

fn fake_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(1_700_000_000_000))
}

fn write_sources(dir: &Path) {
    fs::write(dir.join("service.toml"), SERVICE).expect("write service.toml");
    fs::write(dir.join("domains.toml"), DOMAINS).expect("write domains.toml");
    fs::write(dir.join("strategies.toml"), STRATEGIES).expect("write strategies.toml");
}

fn open(dir: &TestDir) -> FileConfigStore {
    write_sources(dir.path());
    FileConfigStore::open(dir.path(), fake_clock()).expect("store opens valid sources")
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

fn rewrite_service(dir: &Path, switches: u32) {
    let edited = SERVICE.replace(
        "max_switches_per_domain_per_hour = 6",
        &format!("max_switches_per_domain_per_hour = {switches}"),
    );
    fs::write(dir.join("service.toml"), edited).expect("rewrite service.toml");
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
fn learning_provenance_survives_store_load_reload_and_apply() {
    let dir = TestDir::new("learning-provenance");
    let service = SERVICE
        .replace(
            "auto_switch = false",
            "auto_switch = false\npassive_failover = true",
        )
        .to_owned()
        + "\n[learning]\npassive_failover = false\n";
    fs::write(dir.path().join("service.toml"), &service).expect("write service.toml");
    fs::write(dir.path().join("domains.toml"), DOMAINS).expect("write domains.toml");
    fs::write(dir.path().join("strategies.toml"), STRATEGIES).expect("write strategies.toml");

    let store = FileConfigStore::open(dir.path(), fake_clock()).expect("store opens sources");
    let provenance = store.current().service.effective_learning_provenance();
    assert_eq!(provenance.source_section, "learning");
    assert!(!provenance.effective);
    assert_eq!(provenance.limits_value, Some(true));

    let edited = service.replace(
        "max_switches_per_domain_per_hour = 6",
        "max_switches_per_domain_per_hour = 5",
    );
    fs::write(dir.path().join("service.toml"), &edited).expect("rewrite service.toml");
    let report = store.reload_from_sources().expect("source edit reloads");
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert_eq!(
        store
            .current()
            .service
            .effective_learning_provenance()
            .source_section,
        "learning"
    );
    drop(store);

    // The snapshot carries only the encoded legacy off, so a reopened
    // store re-derives the source as limits; reloading the unchanged
    // sources is a no-op version-wise but restores the learning source.
    let reopened = FileConfigStore::open(dir.path(), fake_clock()).expect("store reopens snapshot");
    assert_eq!(
        reopened
            .current()
            .service
            .effective_learning_provenance()
            .source_section,
        "limits"
    );
    let report = reopened
        .reload_from_sources()
        .expect("unchanged sources reload");
    assert_eq!(report.old_version, ConfigVersion::new(2));
    assert_eq!(report.new_version, ConfigVersion::new(2));
    let provenance = reopened.current().service.effective_learning_provenance();
    assert_eq!(provenance.source_section, "learning");
    assert!(!provenance.effective);
    assert_eq!(provenance.limits_value, Some(true));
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
    let reopened =
        FileConfigStore::open(dir.path(), fake_clock()).expect("persisted snapshot reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(2));
    assert_eq!(reopened.current().as_ref(), &candidate);
}

#[test]
fn legacy_active_queue_keeps_the_requested_batch_and_reports_the_adapter_limit() {
    // Schema v1 snapshot from before queue warnings (3291c3d), with default sections omitted.
    const LEGACY_ACTIVE: &str = r#"version = 2

[config.service]
version = 1

[config.service.queue]
capacity = 4096
batch_size = 65
max_wait_micros = 2000

[[config.domains]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[config.strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[config.strategies.parameters]
split_offset = 1
"#;
    let dir = TestDir::new("legacy-queue");
    let path = dir.path().join(ACTIVE_FILE_NAME);
    fs::write(&path, LEGACY_ACTIVE).unwrap();
    let (reopened, warnings) =
        FileConfigStore::open_with_warnings(dir.path(), fake_clock()).unwrap();
    assert_eq!(reopened.current().service.queue.capacity, 4096);
    assert_eq!(reopened.current().service.queue.batch_size, 65);
    assert_eq!(reopened.current().service.queue.max_wait_micros, 2000);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "queue.batch_size_clamped");
    assert_eq!(fs::read(path).unwrap(), LEGACY_ACTIVE.as_bytes());

    let report = reopened.apply(changed(&reopened.current())).unwrap();
    assert_eq!(report.warnings, warnings);
}

#[test]
fn applied_timestamp_comes_from_the_injected_clock() {
    let dir = TestDir::new("clock");
    write_sources(dir.path());
    let clock = Arc::new(FakeClock::new(1_000));
    let store = FileConfigStore::open(dir.path(), clock.clone()).expect("store opens");
    let candidate = changed(store.current().as_ref());

    clock.set(2_000);
    let report = store
        .apply(candidate.clone())
        .expect("valid candidate applies");
    assert_eq!(report.applied_at_ms, 2_000);

    clock.set(3_000);
    let report = store.apply(candidate).expect("no-op apply");
    assert_eq!(report.old_version, report.new_version);
    assert_eq!(report.applied_at_ms, 3_000);
}

#[test]
fn system_clock_reports_epoch_milliseconds() {
    let clock = SystemClock::new();
    assert!(
        clock.wall_clock_ms() > 1_600_000_000_000,
        "system clock must report Unix epoch milliseconds"
    );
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
    let reopened =
        FileConfigStore::open(dir.path(), fake_clock()).expect("replaced snapshot reopens");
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
    let reopened =
        FileConfigStore::open(dir.path(), fake_clock()).expect("last known good reopens");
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
    assert!(
        !dir.path().join(LOCK_FILE_NAME).exists(),
        "failed apply must release the cooperative lock"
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

#[test]
fn reload_persists_initial_sources_without_bumping_version() {
    let dir = TestDir::new("initial-reload");
    let store = open(&dir);
    let report = store
        .reload_from_sources()
        .expect("initial reload succeeds");
    assert_eq!(report.old_version, ConfigVersion::INITIAL);
    assert_eq!(report.new_version, ConfigVersion::INITIAL);
    assert!(dir.path().join(ACTIVE_FILE_NAME).is_file());
    rewrite_service(dir.path(), 4);
    let reopened = open(&dir);
    assert_eq!(reopened.current(), store.current());
}

#[test]
fn rejected_reload_prerequisite_preserves_active_snapshot() {
    let dir = TestDir::new("rejected-reload");
    let store = open(&dir);
    store
        .reload_from_sources()
        .expect("initial reload succeeds");
    let active = dir.path().join(ACTIVE_FILE_NAME);
    let before = fs::read(&active).expect("read snapshot");
    rewrite_service(dir.path(), 4);

    let result = store.reload_from_sources_checked(
        |candidate| {
            assert_eq!(candidate.service.limits.max_switches_per_domain_per_hour, 4);
            Err("service is no longer stopped".to_owned())
        },
        |error| error.to_string(),
    );
    assert_eq!(result, Err("service is no longer stopped".to_owned()));
    assert_eq!(
        fs::read(active).expect("read snapshot after refusal"),
        before
    );
    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
}

#[test]
fn reload_from_sources_picks_up_edits_and_is_idempotent() {
    let dir = TestDir::new("reload");
    let store = open(&dir);

    rewrite_service(dir.path(), 4);
    let report = store.reload_from_sources().expect("source edit reloads");
    assert_eq!(report.old_version, ConfigVersion::INITIAL);
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert_eq!(
        store
            .current()
            .service
            .limits
            .max_switches_per_domain_per_hour,
        4
    );

    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    let bytes_before = fs::read(&active_path).expect("read active snapshot");
    let report = store.reload_from_sources().expect("unchanged sources");
    assert_eq!(report.old_version, ConfigVersion::new(2));
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert_eq!(
        fs::read(&active_path).expect("read active snapshot after replay"),
        bytes_before,
        "reload without source changes must not rewrite the snapshot"
    );

    rewrite_service(dir.path(), 3);
    drop(store);
    let reopened =
        FileConfigStore::open(dir.path(), fake_clock()).expect("active snapshot reopens");
    assert_eq!(
        reopened
            .current()
            .service
            .limits
            .max_switches_per_domain_per_hour,
        4,
        "open must prefer the active snapshot over edited sources"
    );

    let report = reopened
        .reload_from_sources()
        .expect("reload imports source edits");
    assert_eq!(report.old_version, ConfigVersion::new(2));
    assert_eq!(report.new_version, ConfigVersion::new(3));
    assert_eq!(
        reopened
            .current()
            .service
            .limits
            .max_switches_per_domain_per_hour,
        3
    );
}

#[test]
fn reload_from_sources_rejects_invalid_sources_without_activating() {
    let dir = TestDir::new("reload-invalid");
    let store = open(&dir);
    let good = changed(store.current().as_ref());
    store.apply(good.clone()).expect("good candidate applies");

    let broken = SERVICE.replace("failures = 3", "failures = 0");
    fs::write(dir.path().join("service.toml"), broken).expect("write broken service.toml");

    assert!(matches!(
        store.reload_from_sources(),
        Err(ConfigError::Validation(_))
    ));
    assert_eq!(store.current_version(), ConfigVersion::new(2));
    assert_eq!(store.current().as_ref(), &good);

    drop(store);
    let reopened =
        FileConfigStore::open(dir.path(), fake_clock()).expect("last known good reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(2));
    assert_eq!(reopened.current().as_ref(), &good);
}

#[test]
fn another_writer_creating_the_snapshot_is_a_stale_state_error() {
    let dir = TestDir::new("stale-create");
    write_sources(dir.path());
    let clock = fake_clock();
    let first = FileConfigStore::open(dir.path(), clock.clone()).expect("first store opens");
    let second = FileConfigStore::open(dir.path(), clock.clone()).expect("second store opens");

    let mut candidate = changed(second.current().as_ref());
    candidate.service.queue.capacity = 2048;
    second
        .apply(candidate.clone())
        .expect("second writer applies");

    let error = first
        .apply(changed(first.current().as_ref()))
        .expect_err("first writer must not overwrite the snapshot");
    assert!(
        matches!(error, ConfigError::StaleState { .. }),
        "got {error}"
    );
    assert_eq!(first.current_version(), ConfigVersion::INITIAL);
    assert!(matches!(
        first.reload_from_sources(),
        Err(ConfigError::StaleState { .. })
    ));

    drop(first);
    let reopened = FileConfigStore::open(dir.path(), clock).expect("winner snapshot reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(2));
    assert_eq!(reopened.current().as_ref(), &candidate);
}

#[test]
fn another_writer_replacing_the_snapshot_is_a_stale_state_error() {
    let dir = TestDir::new("stale-replace");
    let first = open(&dir);
    let first_candidate = changed(first.current().as_ref());
    first
        .apply(first_candidate.clone())
        .expect("first writer applies");

    let second = FileConfigStore::open(dir.path(), fake_clock()).expect("second store opens later");
    let mut second_candidate = second.current().as_ref().clone();
    second_candidate.service.queue.capacity = 2048;
    second
        .apply(second_candidate.clone())
        .expect("second writer applies");

    let error = first
        .apply(changed(first.current().as_ref()))
        .expect_err("first writer must detect the replaced snapshot");
    assert!(
        matches!(error, ConfigError::StaleState { .. }),
        "got {error}"
    );
    assert_eq!(first.current_version(), ConfigVersion::new(2));
    assert_eq!(first.current().as_ref(), &first_candidate);

    drop(second);
    let reopened = FileConfigStore::open(dir.path(), fake_clock()).expect("newer snapshot reopens");
    assert_eq!(reopened.current_version(), ConfigVersion::new(3));
    assert_eq!(reopened.current().as_ref(), &second_candidate);
}

#[test]
fn legacy_service_sources_load_and_reload_with_a_migration_warning() {
    let dir = TestDir::new("legacy");
    let legacy = SERVICE
        .strip_prefix("version = 1\n")
        .expect("fixture starts with a version line");
    fs::write(dir.path().join("service.toml"), legacy).expect("write legacy service.toml");
    fs::write(dir.path().join("domains.toml"), DOMAINS).expect("write domains.toml");
    fs::write(dir.path().join("strategies.toml"), STRATEGIES).expect("write strategies.toml");

    let (store, warnings) = FileConfigStore::open_with_warnings(dir.path(), fake_clock())
        .expect("legacy sources must load with a warning");
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "schema.version_defaulted");
    assert_eq!(store.current_version(), ConfigVersion::INITIAL);

    let report = store
        .reload_from_sources()
        .expect("unchanged legacy sources reload");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.code == "schema.version_defaulted"),
        "reload report must carry the migration warning: {:?}",
        report.warnings
    );
    assert_eq!(report.old_version, ConfigVersion::INITIAL);
}

#[test]
fn apply_fails_closed_when_the_cooperative_lock_is_held() {
    let dir = TestDir::new("locked");
    let store = open(&dir);
    let before = store.current().as_ref().clone();
    let lock_path = dir.path().join(LOCK_FILE_NAME);
    let held_lock = adpi_config::DirectoryLock::acquire(dir.path()).expect("acquire OS lock");

    let error = store
        .apply(changed(&before))
        .expect_err("the lock must exclude other writers");
    assert!(matches!(error, ConfigError::Locked { .. }), "got {error}");
    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert_eq!(store.current().as_ref(), &before);
    assert!(
        !dir.path().join(ACTIVE_FILE_NAME).exists(),
        "a locked apply must not write a snapshot"
    );
    assert!(lock_path.is_file(), "held lock file remains");

    drop(held_lock);
    let report = store
        .apply(changed(&before))
        .expect("apply succeeds once the lock is free");
    assert_eq!(report.new_version, ConfigVersion::new(2));
    assert!(!lock_path.exists(), "our lock must be removed after apply");
}

#[test]
fn stale_snapshot_is_detected_after_acquiring_the_lock() {
    let dir = TestDir::new("stale-lock");
    let store = open(&dir);
    store
        .apply(changed(store.current().as_ref()))
        .expect("first apply");
    let active_path = dir.path().join(ACTIVE_FILE_NAME);

    // A non-cooperative writer changes the bytes without taking the lock.
    let mut rewritten = fs::read(&active_path).expect("read active snapshot");
    rewritten.extend_from_slice(b"\n# external writer\n");
    fs::write(&active_path, &rewritten).expect("rewrite active snapshot");

    let error = store
        .apply(changed(store.current().as_ref()))
        .expect_err("stale store must not overwrite the snapshot");
    assert!(
        matches!(error, ConfigError::StaleState { .. }),
        "got {error}"
    );
    assert_eq!(
        fs::read(&active_path).expect("read active snapshot after stale apply"),
        rewritten,
        "stale apply must leave the external snapshot untouched"
    );
    assert!(
        !dir.path().join(LOCK_FILE_NAME).exists(),
        "the lock must be released after a stale-state error"
    );
}

#[test]
fn non_finite_parameters_never_activate() {
    let dir = TestDir::new("nan");
    let store = open(&dir);
    let before = store.current().as_ref().clone();
    let mut candidate = changed(&before);
    candidate
        .strategies
        .get_mut(0)
        .expect("fixture has a strategy")
        .parameters
        .insert("split_offset".to_owned(), toml::Value::Float(f64::NAN));

    let error = store
        .apply(candidate)
        .expect_err("non-finite parameters must not activate");
    assert!(matches!(error, ConfigError::Validation(_)), "got {error}");
    assert_eq!(store.current_version(), ConfigVersion::INITIAL);
    assert_eq!(store.current().as_ref(), &before);
    assert!(!dir.path().join(ACTIVE_FILE_NAME).exists());
}

#[test]
fn persisted_snapshot_with_an_unsupported_service_version_is_incompatible() {
    let dir = TestDir::new("snapshot-version");
    let store = open(&dir);
    store
        .apply(changed(store.current().as_ref()))
        .expect("valid candidate applies");

    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    let snapshot = fs::read_to_string(&active_path).expect("read active snapshot");
    let edited = snapshot.replacen(
        "[config.service]\nversion = 1",
        "[config.service]\nversion = 9",
        1,
    );
    assert_ne!(edited, snapshot, "snapshot must contain a service version");
    fs::write(&active_path, &edited).expect("rewrite the snapshot");

    let error = match FileConfigStore::open(dir.path(), fake_clock()) {
        Err(error) => error,
        Ok(_) => panic!("incompatible snapshot must not open"),
    };
    assert!(matches!(
        &error,
        ConfigError::IncompatibleSnapshot { path, .. } if path == &active_path
    ));
    if let ConfigError::IncompatibleSnapshot { message, .. } = &error {
        assert!(message.contains("version 9"), "got {message}");
    }
    assert!(error.to_string().contains("docs/config-recovery.md"));
    assert_eq!(
        fs::read_to_string(&active_path).expect("snapshot remains"),
        edited,
        "opening must never delete or rewrite an incompatible snapshot"
    );
}

#[test]
fn persisted_snapshot_with_unknown_fields_is_incompatible() {
    let dir = TestDir::new("snapshot-unknown-field");
    let store = open(&dir);
    store
        .apply(changed(store.current().as_ref()))
        .expect("valid candidate applies");
    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    let snapshot = fs::read_to_string(&active_path).expect("read active snapshot");
    let edited = format!("unexpected_future_field = true\n{snapshot}");
    fs::write(&active_path, edited).expect("rewrite the snapshot");

    assert!(matches!(
        FileConfigStore::open(dir.path(), fake_clock()),
        Err(ConfigError::IncompatibleSnapshot { .. })
    ));
    assert!(
        active_path.is_file(),
        "incompatible snapshot must be preserved"
    );
}

#[test]
fn corrupted_persisted_snapshot_is_incompatible() {
    let dir = TestDir::new("snapshot-corrupt");
    write_sources(dir.path());
    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    fs::write(&active_path, "version = [\n").expect("write corrupt snapshot");

    assert!(matches!(
        FileConfigStore::open(dir.path(), fake_clock()),
        Err(ConfigError::IncompatibleSnapshot { .. })
    ));
    assert_eq!(
        fs::read_to_string(&active_path).expect("corrupt snapshot remains"),
        "version = [\n"
    );
}

#[test]
fn active_snapshot_that_is_not_a_file_is_incompatible() {
    let dir = TestDir::new("snapshot-not-file");
    write_sources(dir.path());
    let active_path = dir.path().join(ACTIVE_FILE_NAME);
    fs::create_dir(&active_path).expect("create active.toml directory");

    assert!(matches!(
        FileConfigStore::open(dir.path(), fake_clock()),
        Err(ConfigError::IncompatibleSnapshot { .. })
    ));
    assert!(
        active_path.is_dir(),
        "wrong-type snapshot must be preserved"
    );
}

#[test]
fn same_process_writers_are_serialized_instead_of_false_locked() {
    let dir = TestDir::new("same-process");
    write_sources(dir.path());
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let clock = Arc::new(BlockingClock {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        first: AtomicBool::new(true),
    });
    let store = Arc::new(
        FileConfigStore::open(dir.path(), clock).expect("store opens with blocking clock"),
    );
    let first_candidate = changed(store.current().as_ref());
    let second_candidate = changed(store.current().as_ref());
    let first_store = Arc::clone(&store);
    let first = std::thread::spawn(move || first_store.apply(first_candidate));
    entered.wait();

    let attempted = Arc::new(Barrier::new(2));
    let second_store = Arc::clone(&store);
    let second_attempted = Arc::clone(&attempted);
    let second = std::thread::spawn(move || {
        second_attempted.wait();
        second_store.apply(second_candidate)
    });
    attempted.wait();
    release.wait();

    assert!(first.join().expect("first writer").is_ok());
    match second.join().expect("second writer") {
        Ok(_) | Err(ConfigError::StaleState { .. }) => {}
        Err(error) => panic!("same-process writer must not fail as Locked: {error}"),
    }
    assert!(
        !dir.path().join(LOCK_FILE_NAME).exists(),
        "lock must be released"
    );
}

#[test]
fn validation_failure_releases_the_directory_lock() {
    let dir = TestDir::new("validation-lock-release");
    let store = open(&dir);
    let before = store.current().as_ref().clone();

    assert!(matches!(
        store.apply(invalid(&before)),
        Err(ConfigError::Validation(_))
    ));
    assert!(!dir.path().join(LOCK_FILE_NAME).exists());

    store
        .apply(changed(&before))
        .expect("a valid apply must succeed after validation failure");
    assert!(!dir.path().join(LOCK_FILE_NAME).exists());
}

#[test]
fn rust_candidate_domains_are_canonicalized_before_persistence() {
    let dir = TestDir::new("canonical-apply");
    let store = open(&dir);
    let mut candidate = changed(store.current().as_ref());
    candidate.domains[0].pattern = "Discord.COM.".to_owned();

    let first = store
        .apply(candidate.clone())
        .expect("first canonicalization apply");
    assert_eq!(first.new_version, ConfigVersion::new(2));
    assert_eq!(store.current().domains[0].pattern, "discord.com");
    drop(store);

    let reopened = FileConfigStore::open(dir.path(), fake_clock()).expect("reopen snapshot");
    assert_eq!(reopened.current().domains[0].pattern, "discord.com");
    let second = reopened
        .apply(candidate)
        .expect("reapplying the same non-canonical input must be a no-op");
    assert_eq!(second.old_version, ConfigVersion::new(2));
    assert_eq!(second.new_version, ConfigVersion::new(2));
}
