//! Contracts for the local audit log, Event Log bridge and Controller adapter.
//!
//! The tests only use the rolling file and the in-memory Event Log sink. No
//! source is registered and no Event Log handle is opened.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adpi_core::selection::{SelectionPolicy, SelectorController};
use adpi_core::traits::Controller;
use adpi_core::{FlowProbeOwnership, HandshakeOutcome, IpFlowDecision, ProbeToken, RuleKey};
use adpi_model::{AuditCategory, AuditEvent, Decision, DomainName, FlowKey, Protocol, StrategyId};
use adpi_win::audit::{
    audit_event_id, bound_tail, read_tail, AuditController, AuditLogger, LogSink, PrivacyPolicy,
    RollingFileLog, AUDIT_CLASSIFICATION_EVENT_ID, AUDIT_CONFIGURATION_EVENT_ID,
    AUDIT_DECISION_EVENT_ID, AUDIT_FAULT_EVENT_ID, AUDIT_OBSERVATION_EVENT_ID,
    AUDIT_SERVICE_EVENT_ID, DEFAULT_LOG_FILE, DEFAULT_MAX_LOG_BYTES, LOG_TAIL_MAX_BYTES,
    ROTATION_LOCK_FILE,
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

    let line = read_tail(&dir, 1).lines.pop().unwrap();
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
    let lock_path = dir.join(ROTATION_LOCK_FILE);

    log.write_line(&"a".repeat(80)).unwrap();
    #[cfg(windows)]
    let _held_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&lock_path)
            .unwrap()
    };
    #[cfg(not(windows))]
    std::fs::write(&lock_path, b"other process").unwrap();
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

    #[cfg(windows)]
    drop(_held_lock);
    std::fs::remove_file(&lock_path).unwrap();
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

    let tail = read_tail(&dir, 10);
    assert_eq!(tail.lines, vec![second.clone(), third.clone()]);
    // Хранятся ровно два файла: один архив и текущий, первый архив вытеснен.
    assert_eq!(tail.available, 2);
    assert_eq!(read_tail(&dir, 1).lines, vec![third]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug, Default)]
struct Counters {
    observed: AtomicUsize,
    completed: AtomicUsize,
    failures: AtomicUsize,
    successes: AtomicUsize,
    outcomes: AtomicUsize,
    probe_queries: AtomicUsize,
    decided_ip: AtomicUsize,
    outcome_keys: Mutex<Vec<RuleKey>>,
    outcome_ownership: Mutex<Vec<FlowProbeOwnership>>,
    decided_at: Mutex<Vec<Duration>>,
    last_success: Mutex<Option<(String, String, Duration)>>,
}

#[derive(Debug, Clone, Default)]
struct RecordingController {
    counters: Arc<Counters>,
}

impl Controller for RecordingController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn decide_at(
        &mut self,
        _flow: &FlowKey,
        _domain: Option<&DomainName>,
        now: Duration,
    ) -> Decision {
        self.counters
            .decided_at
            .lock()
            .expect("decided_at lock")
            .push(now);
        Decision::Probe(StrategyId::new("tls_split"))
    }

    fn decide_ip(
        &mut self,
        _flow: &FlowKey,
        _ip: Ipv4Addr,
        _now: Duration,
    ) -> Option<IpFlowDecision> {
        self.counters.decided_ip.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn observe(&self, _event: &AuditEvent) {
        self.counters.observed.fetch_add(1, Ordering::Relaxed);
    }

    fn record_success(
        &mut self,
        _flow: &FlowKey,
        domain: &DomainName,
        strategy: &StrategyId,
        latency: Duration,
        _now: Duration,
    ) {
        self.counters.successes.fetch_add(1, Ordering::Relaxed);
        *self.counters.last_success.lock().expect("success lock") = Some((
            domain.as_str().to_owned(),
            strategy.as_str().to_owned(),
            latency,
        ));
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

    fn record_outcome(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        _outcome: HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
    ) {
        self.counters.outcomes.fetch_add(1, Ordering::Relaxed);
    }

    fn flow_probe_ownership(&self, _flow: &FlowKey) -> FlowProbeOwnership {
        self.counters.probe_queries.fetch_add(1, Ordering::Relaxed);
        FlowProbeOwnership {
            domain_probe: Some(ProbeToken {
                generation: 7,
                deadline: Duration::from_secs(1),
            }),
            global_probe: false,
        }
    }

    fn record_outcome_with_probe(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        _outcome: HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
        ownership: FlowProbeOwnership,
    ) {
        self.counters
            .outcome_ownership
            .lock()
            .expect("ownership lock")
            .push(ownership);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome_for_key_with_probe(
        &mut self,
        _flow: &FlowKey,
        key: &RuleKey,
        _strategy: &StrategyId,
        _outcome: HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
        _ownership: FlowProbeOwnership,
    ) {
        self.counters
            .outcome_keys
            .lock()
            .expect("outcome keys lock")
            .push(key.clone());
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
    let ip = Ipv4Addr::new(198, 51, 100, 20);
    assert_eq!(adapter.decide_ip(&sample_flow(), ip, Duration::ZERO), None);
    adapter.record_outcome_for_key_with_probe(
        &sample_flow(),
        &RuleKey::ipv4(ip),
        &strategy,
        HandshakeOutcome::Timeout,
        Duration::from_millis(4),
        Duration::from_secs(2),
        FlowProbeOwnership::default(),
    );

    assert_eq!(counters.observed.load(Ordering::Relaxed), 1);
    assert_eq!(counters.completed.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failures.load(Ordering::Relaxed), 1);
    assert_eq!(
        counters.decided_ip.load(Ordering::Relaxed),
        1,
        "the wrapper must not swallow the IPv4 decision path"
    );
    assert_eq!(
        *counters.outcome_keys.lock().expect("outcome keys lock"),
        vec![RuleKey::ipv4(ip)],
        "the wrapper must preserve the exact selector key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_controller_forwards_probe_ownership_and_the_timed_out_outcome() {
    let dir = temp_dir("outcome-ownership");
    let counters = Arc::new(Counters::default());
    let inner = RecordingController {
        counters: Arc::clone(&counters),
    };
    let mut adapter = AuditController::new(
        inner,
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
    );
    let flow = sample_flow();
    let domain = DomainName::parse("blocked.example").unwrap();
    let strategy = StrategyId::new("tls_split");

    let ownership = adapter.flow_probe_ownership(&flow);
    assert_eq!(ownership.domain_probe.unwrap().generation, 7);
    adapter.record_outcome_with_probe(
        &flow,
        &domain,
        &strategy,
        HandshakeOutcome::Timeout,
        Duration::from_millis(100),
        Duration::from_secs(2),
        ownership,
    );

    assert_eq!(counters.probe_queries.load(Ordering::Relaxed), 1);
    assert_eq!(
        *counters.outcome_ownership.lock().expect("ownership lock"),
        vec![ownership],
        "the audit decorator must forward captured probe ownership unchanged"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_controller_forwards_record_outcome_to_the_inner_controller() {
    let dir = temp_dir("outcome");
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

    adapter.record_outcome(
        &sample_flow(),
        &domain,
        &strategy,
        HandshakeOutcome::Timeout,
        Duration::from_millis(3),
        Duration::from_secs(1),
    );

    assert_eq!(
        counters.outcomes.load(Ordering::Relaxed),
        1,
        "the audit adapter must not swallow observer outcomes"
    );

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

    let lines = read_tail(&dir, 10).lines;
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

#[derive(Debug)]
struct FailingLog;

impl LogSink for FailingLog {
    fn write_line(&mut self, _line: &str) -> io::Result<()> {
        Err(io::Error::other("disk is full"))
    }
}

#[test]
fn audit_controller_forwards_decide_at_and_record_success() {
    let dir = temp_dir("decide-at");
    let counters = Arc::new(Counters::default());
    let inner = RecordingController {
        counters: Arc::clone(&counters),
    };
    let mut adapter = AuditController::new(
        inner,
        RollingFileLog::new(&dir, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
    );
    let flow = sample_flow();
    let domain = DomainName::parse("blocked.example").unwrap();
    let strategy = StrategyId::new("tls_split");

    let decision = adapter.decide_at(&flow, Some(&domain), Duration::from_secs(7));
    assert_eq!(decision, Decision::Probe(strategy.clone()));

    adapter.record_success(
        &flow,
        &domain,
        &strategy,
        Duration::from_millis(5),
        Duration::from_secs(8),
    );

    assert_eq!(
        *counters.decided_at.lock().expect("decided_at lock"),
        vec![Duration::from_secs(7)]
    );
    assert_eq!(counters.successes.load(Ordering::Relaxed), 1);
    assert_eq!(
        *counters.last_success.lock().expect("success lock"),
        Some((
            "blocked.example".to_owned(),
            "tls_split".to_owned(),
            Duration::from_millis(5),
        ))
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_failures_are_counted_and_do_not_block_the_inner_controller() {
    let counters = Arc::new(Counters::default());
    let inner = RecordingController {
        counters: Arc::clone(&counters),
    };
    let adapter = AuditController::new(inner, FailingLog, MemoryEventLog::default());

    adapter.observe(&sample_event(1, AuditCategory::Fault));

    assert_eq!(adapter.audit_failures(), 1);
    assert_eq!(counters.observed.load(Ordering::Relaxed), 1);
    assert_eq!(adapter.with_events(|events| events.records().len()), 1);
    assert_eq!(adpi_win::audit::AUDIT_FAILURE_METRIC, "audit.failures");
}

#[test]
fn an_unwritable_log_directory_counts_a_failure_and_keeps_the_decision() {
    let dir = temp_dir("unwritable");
    // A regular file at the log path makes RollingFileLog::create_dir_all fail
    // with a real I/O error instead of a mock.
    let blocked = dir.join("not-a-directory");
    std::fs::write(&blocked, b"blocked").unwrap();
    let counters = Arc::new(Counters::default());
    let inner = RecordingController {
        counters: Arc::clone(&counters),
    };
    let adapter = AuditController::new(
        inner,
        RollingFileLog::new(&blocked, DEFAULT_MAX_LOG_BYTES),
        MemoryEventLog::default(),
    );

    assert_eq!(adapter.decide(&sample_flow(), None), Decision::Direct);
    adapter.observe(&sample_event(1, AuditCategory::Decision));

    assert_eq!(adapter.audit_failures(), 1);
    assert_eq!(
        counters.observed.load(Ordering::Relaxed),
        1,
        "the inner controller must still see the event"
    );
    assert_eq!(
        adapter.decide(&sample_flow(), None),
        Decision::Direct,
        "a failed audit write must not change the packet decision"
    );
    assert_eq!(
        adapter.with_events(|events| events.records().len()),
        1,
        "the Event Log channel still receives the record"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn audit_controller_is_send_and_sync_when_its_parts_are() {
    assert_send_sync::<AuditController<RecordingController, RollingFileLog, MemoryEventLog>>();
}

#[test]
fn read_tail_survives_non_utf8_and_torn_lines() {
    let dir = temp_dir("bytes");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"{\"timestamp_ms\":1}\n");
    bytes.extend_from_slice(&[0xff, 0xfe, b'\n']);
    bytes.extend_from_slice(b"torn record");
    std::fs::write(dir.join(DEFAULT_LOG_FILE), bytes).unwrap();

    let tail = read_tail(&dir, 10);

    assert_eq!(tail.lines.len(), 3, "{:?}", tail.lines);
    assert!(tail.lines[1].contains('\u{FFFD}'), "{:?}", tail.lines[1]);
    assert_eq!(tail.lines[2], "torn record");
    assert_eq!(tail.available, 3);
    assert_eq!(tail.unreadable, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_tail_counts_unreadable_files_without_failing_the_tail() {
    let dir = temp_dir("unreadable");
    std::fs::create_dir_all(dir.join(DEFAULT_LOG_FILE)).unwrap();
    std::fs::write(dir.join(format!("{DEFAULT_LOG_FILE}.1")), "kept\n").unwrap();

    let tail = read_tail(&dir, 10);

    assert_eq!(tail.lines, vec!["kept".to_owned()]);
    assert_eq!(tail.available, 1);
    assert_eq!(tail.unreadable, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bound_tail_limits_lines_bytes_and_control_characters() {
    let short = vec!["a".repeat(10), "b".repeat(10), "c".repeat(10)];

    assert_eq!(
        bound_tail(&short, 2, 100),
        vec!["b".repeat(10), "c".repeat(10)]
    );

    let long = "x".repeat(LOG_TAIL_MAX_BYTES * 2);
    let selected = bound_tail(&[long], 10, LOG_TAIL_MAX_BYTES);
    assert_eq!(selected.len(), 1);
    assert!(
        selected[0].len() <= LOG_TAIL_MAX_BYTES,
        "{} bytes",
        selected[0].len()
    );
    assert!(selected[0].ends_with("[truncated]"), "{}", selected[0]);

    assert_eq!(bound_tail(&["a\u{7}b".to_owned()], 10, 100), vec!["a?b"]);
}
