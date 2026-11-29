//! Composition-root tests for the production data path.
//!
//! Every test drives a fake loader, adapter and source/sink pair; no vendor
//! DLL, no driver and no real WinDivert handle is involved. The fakes record
//! the startup, shutdown and release order in one shared log, so the tests can
//! prove that the loader -> adapter -> pipeline order holds, that a failed
//! start leaves nothing alive, and that the adapter is closed before the
//! loader releases its module.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use adpi_config::ConfigBundle;
use adpi_core::{PacketSink, PacketSource};
use adpi_model::PacketRecord;
use adpi_win::divert::{AdapterStats, CloseOutcome, DivertError, WinDivertBinding};
use adpi_win::metrics::{
    LocalMetrics, CLOSE_TIMEOUT_METRIC, LOST_PACKET_METRIC, SHUTDOWN_FAILURE_METRIC,
};
use adpi_win::production::{
    build_runtime_policy, start_with_factory, DataPathConfig, DataPathError, DataPathFactory,
    DataPathLoader, OpenedAdapter,
};
use adpi_win::windivert_loader::LoaderError;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

/// Ordered journal shared by every fake.
#[derive(Clone, Debug, Default)]
struct Log {
    entries: Arc<Mutex<Vec<String>>>,
}

impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(entry.into());
    }

    fn snapshot(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn count(&self, entry: &str) -> usize {
        self.snapshot().iter().filter(|line| *line == entry).count()
    }

    fn index(&self, entry: &str) -> Option<usize> {
        self.snapshot().iter().position(|line| line == entry)
    }

    fn wait_for(&self, entry: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.index(entry).is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "timed out waiting for {entry}; recorded events: {:?}",
            self.snapshot()
        );
    }
}

fn index_of(log: &Log, entry: &str) -> usize {
    log.index(entry)
        .unwrap_or_else(|| panic!("missing {entry}; recorded events: {:?}", log.snapshot()))
}

/// Shared state of the fake packet source.
#[derive(Debug, Default)]
struct SourceState {
    inner: Mutex<SourceInner>,
    ready: Condvar,
}

#[derive(Debug, Default)]
struct SourceInner {
    queue: VecDeque<PacketRecord>,
    closed: bool,
    announced: bool,
}

impl SourceState {
    fn push(&self, packet: PacketRecord) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.queue.push_back(packet);
        self.ready.notify_all();
    }

    fn close(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.closed = true;
        self.ready.notify_all();
    }

    fn recv(&self) -> Option<PacketRecord> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(packet) = inner.queue.pop_front() {
                return Some(packet);
            }
            if inner.closed {
                return None;
            }
            inner = self
                .ready
                .wait(inner)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Returns true exactly once, when the packet thread first asks for work.
    fn announce(&self) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.announced {
            return false;
        }
        inner.announced = true;
        true
    }
}

/// Fake source: hands out queued packets, then blocks until the adapter closes.
struct FakeSource {
    state: Arc<SourceState>,
    log: Log,
}

impl PacketSource for FakeSource {
    type Error = DivertError;

    fn recv(&mut self) -> Result<Option<PacketRecord>, Self::Error> {
        if self.state.announce() {
            self.log.push("pipeline.recv");
        }
        Ok(self.state.recv())
    }
}

/// Fake sink: records sends and signals the end of the packet thread when dropped.
struct FakeSink {
    log: Log,
    sent: Arc<Mutex<Vec<PacketRecord>>>,
}

impl PacketSink for FakeSink {
    type Error = DivertError;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.log.push("sink.send");
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(packet.clone());
        Ok(())
    }
}

impl Drop for FakeSink {
    fn drop(&mut self) {
        self.log.push("thread.exit");
    }
}

/// Fake adapter handle: one close call, an optional stats snapshot, and a wakeup.
#[derive(Debug)]
struct FakeHandle {
    log: Log,
    source: Arc<SourceState>,
    closed: AtomicBool,
    shared_closed: Arc<AtomicBool>,
    outcome: CloseOutcome,
    stats: AdapterStats,
}

impl adpi_win::production::AdapterHandle for FakeHandle {
    fn close(&self) -> CloseOutcome {
        if self.closed.swap(true, Ordering::SeqCst) {
            return CloseOutcome::AlreadyClosed;
        }
        self.log.push("adapter.close");
        self.shared_closed.store(true, Ordering::SeqCst);
        self.source.close();
        self.outcome
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }

    fn stats(&self) -> Option<AdapterStats> {
        Some(self.stats)
    }
}

/// Fake loader: proves that binding is never called by a fake factory and
/// complains if it is released while the adapter is still open.
struct FakeLoader {
    log: Log,
    opened: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

impl Drop for FakeLoader {
    fn drop(&mut self) {
        if self.opened.load(Ordering::SeqCst) && !self.closed.load(Ordering::SeqCst) {
            self.log.push("loader.drop.before.adapter.close");
        }
        self.log.push("loader.drop");
    }
}

impl DataPathLoader for FakeLoader {
    unsafe fn binding(&self) -> WinDivertBinding {
        unreachable!("fake factory never resolves a real WinDivert binding")
    }
}

/// Factory that builds the fakes and can fail at either startup stage.
struct FakeFactory {
    log: Log,
    source: Arc<SourceState>,
    sent: Arc<Mutex<Vec<PacketRecord>>>,
    opened: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    fail_load: bool,
    fail_open: bool,
    close_outcome: CloseOutcome,
    stats: AdapterStats,
}

impl FakeFactory {
    fn new() -> Self {
        Self {
            log: Log::default(),
            source: Arc::new(SourceState::default()),
            sent: Arc::new(Mutex::new(Vec::new())),
            opened: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            fail_load: false,
            fail_open: false,
            close_outcome: CloseOutcome::Closed,
            stats: AdapterStats::default(),
        }
    }

    fn sent(&self) -> Vec<PacketRecord> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl DataPathFactory for FakeFactory {
    type Loader = FakeLoader;
    type Source = FakeSource;
    type Sink = FakeSink;

    fn load(&self, _install_root: &Path) -> Result<Self::Loader, DataPathError> {
        self.log.push("loader");
        if self.fail_load {
            return Err(DataPathError::Loader(LoaderError::Missing));
        }
        Ok(FakeLoader {
            log: self.log.clone(),
            opened: Arc::clone(&self.opened),
            closed: Arc::clone(&self.closed),
        })
    }

    fn open(
        &self,
        _loader: &Self::Loader,
        _config: &DataPathConfig,
        _metrics: &LocalMetrics,
    ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError> {
        self.log.push("adapter.open");
        if self.fail_open {
            return Err(DataPathError::Adapter(DivertError::Open { code: 5 }));
        }
        self.opened.store(true, Ordering::SeqCst);
        Ok(OpenedAdapter {
            source: FakeSource {
                state: Arc::clone(&self.source),
                log: self.log.clone(),
            },
            sink: FakeSink {
                log: self.log.clone(),
                sent: Arc::clone(&self.sent),
            },
            handle: Arc::new(FakeHandle {
                log: self.log.clone(),
                source: Arc::clone(&self.source),
                closed: AtomicBool::new(false),
                shared_closed: Arc::clone(&self.closed),
                outcome: self.close_outcome,
                stats: self.stats,
            }),
        })
    }
}

const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;

fn bundle(strategies: &str, domains: &str) -> ConfigBundle {
    ConfigBundle::from_toml_strs("version = 1\n", domains, strategies).expect("bundle parses")
}

fn config() -> DataPathConfig {
    DataPathConfig {
        config: bundle(STRATEGIES, DOMAINS),
        install_root: PathBuf::from(r"C:\fake\windivert"),
    }
}

#[test]
fn startup_order_is_loader_then_adapter_then_pipeline() {
    let factory = FakeFactory::new();

    let _data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");

    factory.log.wait_for("pipeline.recv");
    let loader = index_of(&factory.log, "loader");
    let adapter = index_of(&factory.log, "adapter.open");
    let pipeline = index_of(&factory.log, "pipeline.recv");
    assert!(
        loader < adapter && adapter < pipeline,
        "expected loader < adapter < pipeline, got {:?}",
        factory.log.snapshot()
    );
}

#[test]
fn a_load_failure_starts_nothing() {
    let mut factory = FakeFactory::new();
    factory.fail_load = true;

    let error = start_with_factory(&factory, config(), LocalMetrics::new())
        .expect_err("a missing loader must fail the start");

    assert!(matches!(error, DataPathError::Loader(LoaderError::Missing)));
    assert_eq!(factory.log.snapshot(), vec!["loader".to_owned()]);
}

#[test]
fn an_adapter_failure_releases_the_loader_without_a_thread() {
    let mut factory = FakeFactory::new();
    factory.fail_open = true;

    let error = start_with_factory(&factory, config(), LocalMetrics::new())
        .expect_err("an adapter error must fail the start");

    assert!(matches!(error, DataPathError::Adapter(_)));
    let entries = factory.log.snapshot();
    assert_eq!(
        entries,
        vec![
            "loader".to_owned(),
            "adapter.open".to_owned(),
            "loader.drop".to_owned()
        ]
    );
    assert!(!entries.iter().any(|entry| entry == "pipeline.recv"));
}

#[test]
fn a_policy_failure_closes_the_adapter_before_releasing_the_loader() {
    let factory = FakeFactory::new();
    let bad_strategies = STRATEGIES.replace("split_offset = 1", "split_offset = 0");
    let mut data_path_config = config();
    data_path_config.config = bundle(&bad_strategies, DOMAINS);

    let error = start_with_factory(&factory, data_path_config, LocalMetrics::new())
        .expect_err("an unbuildable strategy must fail the start");

    assert!(
        matches!(error, DataPathError::Policy(_)),
        "expected a clear policy error, got {error:?}"
    );
    let entries = factory.log.snapshot();
    assert!(!entries.iter().any(|entry| entry == "pipeline.recv"));
    assert!(
        !entries
            .iter()
            .any(|entry| entry == "loader.drop.before.adapter.close"),
        "the loader outlived the adapter: {entries:?}"
    );
    assert!(
        index_of(&factory.log, "adapter.close") < index_of(&factory.log, "loader.drop"),
        "the adapter must stop before the loader is released: {entries:?}"
    );
}

#[test]
fn stop_is_idempotent_and_joins_before_releasing_the_loader() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.stop();
    data_path.stop();

    assert_eq!(factory.log.count("adapter.close"), 1);
    assert_eq!(factory.log.count("thread.exit"), 1);
    assert_eq!(factory.log.count("loader.drop"), 1);
    let entries = factory.log.snapshot();
    assert!(
        index_of(&factory.log, "adapter.close") < index_of(&factory.log, "thread.exit"),
        "the handle must be closed before the thread is joined: {entries:?}"
    );
    assert!(
        index_of(&factory.log, "thread.exit") < index_of(&factory.log, "loader.drop"),
        "the thread must be joined before the loader is released: {entries:?}"
    );
}

#[test]
fn dropping_the_data_path_stops_the_adapter_before_the_loader() {
    let factory = FakeFactory::new();
    {
        let _data_path =
            start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
        factory.log.wait_for("pipeline.recv");
    }

    let entries = factory.log.snapshot();
    assert!(
        !entries
            .iter()
            .any(|entry| entry == "loader.drop.before.adapter.close"),
        "the loader was released while the adapter could still call it: {entries:?}"
    );
    assert!(
        index_of(&factory.log, "adapter.close") < index_of(&factory.log, "loader.drop"),
        "the adapter must stop before the loader is released: {entries:?}"
    );
}

#[test]
fn pause_and_resume_are_observable_and_refused_after_stop() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    assert!(!data_path.is_paused());
    assert!(data_path.control().is_open());

    data_path.pause().expect("pause while running");
    assert!(data_path.is_paused());
    assert!(data_path.control().is_paused());

    data_path.resume().expect("resume while running");
    assert!(!data_path.is_paused());

    data_path.stop();
    assert!(matches!(data_path.pause(), Err(DataPathError::Stopped)));
    assert!(matches!(data_path.resume(), Err(DataPathError::Stopped)));
    assert!(data_path.control().is_stopping());
    assert!(!data_path.control().is_open());
}

#[test]
fn the_pipeline_forwards_an_unknown_flow_direct() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let packet = generate::tcp_packet(443, 1, 0x18, b"hello");
    factory.source.push(packet.clone());

    let deadline = Instant::now() + Duration::from_secs(5);
    while factory.sent().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let sent = factory.sent();
    assert_eq!(sent.len(), 1, "the packet must not be duplicated");
    assert_eq!(sent[0].bytes, packet.bytes);
    assert_eq!(
        metrics.snapshot().counters.get("pipeline.direct"),
        Some(&1),
        "the real pipeline must process the packet"
    );
    drop(data_path);
}

#[test]
fn adapter_stats_are_published_once_when_the_handle_closes() {
    let mut factory = FakeFactory::new();
    factory.stats = AdapterStats {
        lost_after_close: 2,
        close_timeouts: 1,
        shutdown_failures: 3,
        ..AdapterStats::default()
    };
    let metrics = LocalMetrics::new();
    let mut data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.stop();
    data_path.stop();

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.counters.get(LOST_PACKET_METRIC), Some(&2));
    assert_eq!(snapshot.counters.get(CLOSE_TIMEOUT_METRIC), Some(&1));
    assert_eq!(snapshot.counters.get(SHUTDOWN_FAILURE_METRIC), Some(&3));
}

#[test]
fn a_failed_close_keeps_the_loader_alive_and_detaches_the_thread() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.stop();

    let entries = factory.log.snapshot();
    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(
        !entries.iter().any(|entry| entry == "loader.drop"),
        "a failed close must not release the module under a live recv: {entries:?}"
    );
}

#[test]
fn runtime_policy_uses_the_allowlist_and_strategy_registry() {
    let bundle = bundle(STRATEGIES, DOMAINS);
    let policy = build_runtime_policy(&bundle).expect("policy builds");

    let domain = adpi_model::DomainName::parse("discord.com").expect("valid domain");
    let candidates = policy
        .candidates
        .get(&domain)
        .expect("domain is allowlisted");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].as_str(), "tls_split");
    assert!(policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_split"))
        .is_some());

    let unlisted = adpi_model::DomainName::parse("example.net").expect("valid domain");
    assert!(!policy.candidates.contains_key(&unlisted));
}

#[test]
fn runtime_policy_maps_limits_into_the_selector_and_budget() {
    let service = r#"version = 1

[limits]
start_mode = "demand"
auto_switch = false
updates = { mode = "disabled", source = "github_releases" }
max_switches_per_domain_per_hour = 2
min_dwell_seconds = 7
handshake_budget_micros = 900
"#;
    let bundle = ConfigBundle::from_toml_strs(service, DOMAINS, STRATEGIES).expect("bundle parses");

    let policy = build_runtime_policy(&bundle).expect("policy builds");

    assert_eq!(policy.selection.max_switches_per_domain_per_hour, 2);
    assert_eq!(policy.selection.min_dwell, Duration::from_secs(7));
    assert_eq!(policy.pipeline.handshake_budget, Duration::from_micros(900));
}

#[test]
fn runtime_policy_skips_rules_it_cannot_represent_instead_of_widening() {
    let domains = r#"version = 1

[[rules]]
pattern = "*.doubleclick.net"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = bundle(STRATEGIES, domains);

    let policy = build_runtime_policy(&bundle).expect("wildcard allow is not fatal");

    assert!(policy.candidates.is_empty());
    assert_eq!(policy.skipped_rules.len(), 1);
    assert!(policy.skipped_rules[0].contains("*.doubleclick.net"));
}

#[test]
fn an_unknown_enabled_strategy_is_a_clear_policy_error() {
    let strategies = r#"version = 1

[[strategies]]
id = "tls_disorder"
enabled = true
risk = "low"
cost = 10
"#;
    let bundle = bundle(strategies, DOMAINS);

    let error = build_runtime_policy(&bundle).expect_err("unknown id fails");

    let DataPathError::Policy(message) = error else {
        panic!("expected a policy error");
    };
    assert!(
        message.contains("tls_disorder"),
        "the error must name the strategy: {message}"
    );
}

#[test]
fn a_disabled_strategy_is_not_built() {
    let strategies = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = false
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 0
"#;
    let bundle = bundle(strategies, DOMAINS);

    let policy = build_runtime_policy(&bundle).expect("a disabled strategy is not used");

    assert!(policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_split"))
        .is_none());
    assert!(policy.candidates.is_empty());
}
