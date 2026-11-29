//! Contracts for the local audit log, Event Log bridge and Controller adapter.
//!
//! The tests only use the rolling file and the in-memory Event Log sink. No
//! source is registered and no Event Log handle is opened.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use adpi_core::selection::{SelectionPolicy, SelectorController};
use adpi_core::traits::Controller;
use adpi_model::{AuditCategory, AuditEvent, Decision, DomainName, FlowKey, Protocol, StrategyId};
use adpi_win::audit::{
    audit_event_id, read_tail, AuditController, AuditLogger, LogSink, PrivacyPolicy,
    RollingFileLog, AUDIT_CLASSIFICATION_EVENT_ID, AUDIT_CONFIGURATION_EVENT_ID,
    AUDIT_DECISION_EVENT_ID, AUDIT_FAULT_EVENT_ID, AUDIT_OBSERVATION_EVENT_ID,
    AUDIT_SERVICE_EVENT_ID, DEFAULT_MAX_LOG_BYTES, ROTATION_LOCK_FILE,
};
use adpi_win::eventlog::{
    format_utc_ms, EventLevel, MemoryEventLog, EVENT_SOURCE, IPC_ERROR_EVENT_ID,
    SERVICE_ERROR_EVENT_ID, SERVICE_PAUSED_EVENT_ID, SERVICE_RESUMED_EVENT_ID,
    SERVICE_STARTED_EVENT_ID, SERVICE_STOPPED_EVENT_ID,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(name: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("adpi-audit-{name}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn sample_flow() -> FlowKey {
    FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "203.0.113.7".parse().unwrap(),
        50_000,
        443,
        Protocol::Tcp,
    )
}

fn sample_event(timestamp_ms: u64, category: AuditCategory) -> AuditEvent {
    AuditEvent::new(timestamp_ms, category)
        .with_domain(DomainName::parse("blocked.example").unwrap())
        .with_flow(sample_flow())
        .with_strategy(StrategyId::new("tls_split"))
        .with_reason("blocked.example is excluded by policy")
}

fn logger_with(directory: &PathBuf) -> AuditLogger<RollingFileLog, MemoryEventLog> {
    AuditLogger::new(
        RollingFileLog::new(directory, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
        PrivacyPolicy::redacted(),
    )
}

#[test]
fn audit_event_ids_are_distinct_from_the_service_lifecycle_ids() {
    let audit_ids = [
        AUDIT_SERVICE_EVENT_ID,
        AUDIT_CONFIGURATION_EVENT_ID,
        AUDIT_CLASSIFICATION_EVENT_ID,
        AUDIT_DECISION_EVENT_ID,
        AUDIT_OBSERVATION_EVENT_ID,
        AUDIT_FAULT_EVENT_ID,
    ];
    let lifecycle_ids = [
        SERVICE_STARTED_EVENT_ID,
        SERVICE_STOPPED_EVENT_ID,
        SERVICE_PAUSED_EVENT_ID,
        SERVICE_RESUMED_EVENT_ID,
        SERVICE_ERROR_EVENT_ID,
        IPC_ERROR_EVENT_ID,
    ];

    let unique: std::collections::BTreeSet<u32> = audit_ids.into_iter().collect();
    assert_eq!(unique.len(), audit_ids.len(), "audit ids must be distinct");
    for id in audit_ids {
        assert!(id >= 2_000, "audit id {id} collides with the 1xxx range");
        assert!(
            !lifecycle_ids.contains(&id),
            "audit id {id} is a lifecycle id"
        );
        assert_ne!(id, SERVICE_STARTED_EVENT_ID);
    }

    assert_eq!(
        audit_event_id(AuditCategory::Service),
        AUDIT_SERVICE_EVENT_ID
    );
    assert_eq!(
        audit_event_id(AuditCategory::Configuration),
        AUDIT_CONFIGURATION_EVENT_ID
    );
    assert_eq!(
        audit_event_id(AuditCategory::Classification),
        AUDIT_CLASSIFICATION_EVENT_ID
    );
    assert_eq!(
        audit_event_id(AuditCategory::Decision),
        AUDIT_DECISION_EVENT_ID
    );
    assert_eq!(
        audit_event_id(AuditCategory::Observation),
        AUDIT_OBSERVATION_EVENT_ID
    );
    assert_eq!(audit_event_id(AuditCategory::Fault), AUDIT_FAULT_EVENT_ID);
}

#[test]
fn rolling_line_and_event_log_record_share_source_level_and_utc() {
    let dir = temp_dir("consistency");
    let mut logger = logger_with(&dir);

    logger
        .record(&sample_event(1_700_000_000_123, AuditCategory::Fault))
        .unwrap();

    let line = read_tail(&dir, 1).unwrap().pop().unwrap();
    let record = &logger.events().records()[0];

    assert_eq!(record.source, EVENT_SOURCE);
    assert_eq!(record.level, EventLevel::Error);
    assert_eq!(record.event_id, AUDIT_FAULT_EVENT_ID);
    assert_eq!(record.message, line);
    assert!(
        line.contains("\"timestamp\":\"2023-11-14T22:13:20.123Z\""),
        "{line}"
    );
    assert!(!line.contains("blocked.example"), "{line}");
    assert!(!line.contains("203.0.113.7"), "{line}");

    // Один форматтер UTC: запись и строка используют одну форму.
    assert_eq!(format_utc_ms(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    assert_eq!(record.utc.len(), 24);
    assert!(record.utc.ends_with('Z'), "{}", record.utc);
    assert_eq!(&record.utc[4..5], "-");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_fault_categories_are_informational_and_use_their_own_ids() {
    let dir = temp_dir("levels");
    let mut logger = logger_with(&dir);
    let categories = [
        AuditCategory::Service,
        AuditCategory::Configuration,
        AuditCategory::Classification,
        AuditCategory::Decision,
        AuditCategory::Observation,
    ];

    for (index, category) in categories.into_iter().enumerate() {
        logger
            .record(&sample_event(index as u64, category))
            .unwrap();
    }

    let records = logger.events().records();
    assert_eq!(records.len(), categories.len());
    for (record, category) in records.iter().zip(categories) {
        assert_eq!(record.level, EventLevel::Information);
        assert_eq!(record.event_id, audit_event_id(category));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_held_rotation_lock_keeps_the_record_and_skips_rotation() {
    let dir = temp_dir("lock");
    let mut log = RollingFileLog::new(&dir, 100);

    log.write_line(&"a".repeat(80)).unwrap();
    std::fs::write(dir.join(ROTATION_LOCK_FILE), b"other process").unwrap();
    log.write_line(&"b".repeat(80)).unwrap();

    assert!(
        !log.rotated_path().exists(),
        "rotation must wait for the lock"
    );
    assert_eq!(
        std::fs::read_to_string(log.path()).unwrap().lines().count(),
        2,
        "both records must stay in the current file"
    );

    std::fs::remove_file(dir.join(ROTATION_LOCK_FILE)).unwrap();
    log.write_line(&"c".repeat(80)).unwrap();
    assert!(
        log.rotated_path().exists(),
        "rotation resumes after the lock"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tail_reads_rotated_and_current_lines_in_order() {
    let dir = temp_dir("tail");
    let mut log = RollingFileLog::new(&dir, 100);
    let first = "a".repeat(80);
    let second = "b".repeat(80);
    let third = "c".repeat(80);

    log.write_line(&first).unwrap();
    log.write_line(&second).unwrap();
    log.write_line(&third).unwrap();

    assert_eq!(
        read_tail(&dir, 10).unwrap(),
        vec![second.clone(), third.clone()]
    );
    assert_eq!(read_tail(&dir, 1).unwrap(), vec![third]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug, Default)]
struct Counters {
    observed: AtomicUsize,
    completed: AtomicUsize,
    failures: AtomicUsize,
}

#[derive(Debug, Clone, Default)]
struct RecordingController {
    counters: Arc<Counters>,
}

impl Controller for RecordingController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {
        self.counters.observed.fetch_add(1, Ordering::Relaxed);
    }

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.counters.completed.fetch_add(1, Ordering::Relaxed);
    }

    fn record_failure(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
        self.counters.failures.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn audit_controller_forwards_every_controller_call() {
    let dir = temp_dir("forwarding");
    let counters = Arc::new(Counters::default());
    let inner = RecordingController {
        counters: Arc::clone(&counters),
    };
    let mut adapter = AuditController::new(
        inner,
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
    );
    let domain = DomainName::parse("blocked.example").unwrap();
    let strategy = StrategyId::new("tls_split");

    assert_eq!(
        adapter.decide(&sample_flow(), Some(&domain)),
        Decision::Direct
    );
    adapter.observe(&sample_event(1, AuditCategory::Decision));
    adapter.complete_flow(&sample_flow());
    adapter.record_failure(
        &sample_flow(),
        &domain,
        &strategy,
        Duration::from_millis(3),
        Duration::from_secs(1),
    );

    assert_eq!(counters.observed.load(Ordering::Relaxed), 1);
    assert_eq!(counters.completed.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failures.load(Ordering::Relaxed), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fail_open_decision_writes_one_redacted_rolling_log_line() {
    let dir = temp_dir("fail-open");
    let adapter = AuditController::new(
        SelectorController::new(SelectionPolicy::default(), BTreeMap::new()),
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
    );
    let decision = adapter.decide(&sample_flow(), None);
    assert_eq!(decision, Decision::Direct, "unknown domain fails open");

    adapter.observe(&sample_event(1_700_000_000_123, AuditCategory::Fault));

    let lines = read_tail(&dir, 10).unwrap();
    assert_eq!(lines.len(), 1, "one decision must produce one line");
    assert!(!lines[0].contains("blocked.example"), "{}", lines[0]);
    assert!(!lines[0].contains("203.0.113.7"), "{}", lines[0]);
    assert!(lines[0].contains("\"category\":\"fault\""), "{}", lines[0]);

    let record = adapter.with_events(|events| events.records()[0].clone());
    assert_eq!(record.event_id, AUDIT_FAULT_EVENT_ID);
    assert_eq!(record.source, EVENT_SOURCE);
    assert_eq!(record.level, EventLevel::Error);

    let _ = std::fs::remove_dir_all(&dir);
}
