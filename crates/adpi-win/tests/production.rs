#![cfg(windows)]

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
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use adpi_config::{validate_bundle, ConfigBundle, RuleAction};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::{PacketSink, PacketSource, Pipeline, PipelineStep};
use adpi_model::{DomainName, PacketAddr, PacketRecord};
use adpi_packet::{checksum16, parse_quic_initial, PacketView};
use adpi_strategies::quic_fake::{fake_initial, QuicFakeProfile};
use adpi_win::divert::{AdapterStats, CloseOutcome, DivertError, WinDivertBinding};
use adpi_win::metrics::{
    LocalMetrics, CLOSE_TIMEOUT_METRIC, LOST_PACKET_METRIC, SHUTDOWN_FAILURE_METRIC,
};
use adpi_win::production::{
    build_runtime_policy, capture_filter, start_with_factory, DataPathConfig, DataPathControl,
    DataPathError, DataPathFactory, DataPathLoader, OpenedAdapter, RuntimePolicy,
};
use adpi_win::windivert_loader::LoaderError;
use adpi_win::RuleCounts;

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
    terminal: Option<DivertError>,
    recoverable: VecDeque<DivertError>,
    panic_once: bool,
    announced: bool,
}

/// What the fake source returns to the pipeline on one recv.
enum RecvEvent {
    Packet(PacketRecord),
    Closed,
    Failed(DivertError),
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

    fn fail_terminal(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.terminal = Some(DivertError::Closed);
        self.ready.notify_all();
    }

    fn fail_next(&self, error: DivertError) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.recoverable.push_back(error);
        self.ready.notify_all();
    }

    fn panic_next(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.panic_once = true;
        self.ready.notify_all();
    }

    fn recv(&self) -> RecvEvent {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if inner.panic_once {
                inner.panic_once = false;
                drop(inner);
                panic!("fake source panic");
            }
            if let Some(error) = inner.terminal {
                return RecvEvent::Failed(error);
            }
            if let Some(error) = inner.recoverable.pop_front() {
                return RecvEvent::Failed(error);
            }
            if let Some(packet) = inner.queue.pop_front() {
                return RecvEvent::Packet(packet);
            }
            if inner.closed {
                return RecvEvent::Closed;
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
        match self.state.recv() {
            RecvEvent::Packet(packet) => Ok(Some(packet)),
            RecvEvent::Closed => Ok(None),
            RecvEvent::Failed(error) => Err(error),
        }
    }
}

/// Simulates the adapter watchdog closing the handle after a failed send.
///
/// The close succeeds: the handle reports closed, the source is woken and the
/// sticky failure stays false. Only a pipeline that also checks is_open can see
/// that the next send could never succeed.
struct WatchdogClose {
    handle_closed: Arc<AtomicBool>,
    shared_closed: Arc<AtomicBool>,
    source: Arc<SourceState>,
}

/// Fake sink: records sends and signals the end of the packet thread when dropped.
struct FakeSink {
    log: Log,
    sent: Arc<Mutex<Vec<PacketRecord>>>,
    fail_next: Arc<AtomicBool>,
    sticky_failed: Arc<AtomicBool>,
    sticky_on_failure: bool,
    watchdog_close: Option<WatchdogClose>,
}

impl PacketSink for FakeSink {
    type Error = DivertError;

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        // The real adapter refuses every send once the watchdog closed the
        // handle. Mirror that: a fake that recovers after one failure would
        // let a retrying loop look healthy and hide the spin.
        if self
            .watchdog_close
            .as_ref()
            .is_some_and(|watchdog| watchdog.handle_closed.load(Ordering::SeqCst))
        {
            return Err(DivertError::Closed);
        }
        if self.fail_next.swap(false, Ordering::SeqCst) {
            // Simulate the sink watchdog: it fails the send and, when
            // configured, an internal close attempt has already failed without
            // surfacing its outcome.
            if self.sticky_on_failure {
                self.sticky_failed.store(true, Ordering::SeqCst);
            }
            if let Some(watchdog) = &self.watchdog_close {
                // The watchdog close succeeded before the error reached the
                // pipeline: the handle is closed, the recv is woken, and
                // close_failed_sticky stays false.
                watchdog.handle_closed.store(true, Ordering::SeqCst);
                watchdog.shared_closed.store(true, Ordering::SeqCst);
                watchdog.source.close();
            }
            self.log.push("sink.error");
            return Err(DivertError::Send { code: 5 });
        }
        self.log.push("sink.send");
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(packet.clone());
        Ok(())
    }
}

/// Fake adapter handle: one close call, an optional stats snapshot, and a wakeup.
#[derive(Debug)]
struct FakeHandle {
    log: Log,
    source: Arc<SourceState>,
    closed: Arc<AtomicBool>,
    shared_closed: Arc<AtomicBool>,
    outcome: CloseOutcome,
    stats: AdapterStats,
    sticky_failed: Arc<AtomicBool>,
    panic_on_close: bool,
    close_gate: Option<Arc<CloseGate>>,
}

impl adpi_win::production::AdapterHandle for FakeHandle {
    fn close(&self) -> CloseOutcome {
        if self.panic_on_close {
            panic!("fake adapter close panic");
        }
        if self.closed.swap(true, Ordering::SeqCst) {
            return CloseOutcome::AlreadyClosed;
        }
        self.log.push("adapter.close");
        self.shared_closed.store(true, Ordering::SeqCst);
        self.source.close();
        if let Some(gate) = &self.close_gate {
            gate.enter();
        }
        self.outcome
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }

    fn close_failed_sticky(&self) -> bool {
        self.sticky_failed.load(Ordering::SeqCst)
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

/// Gate that holds a normal adapter close inside `close()`.
#[derive(Debug, Default)]
struct CloseGate {
    entered: Mutex<bool>,
    entered_ready: Condvar,
    release: Mutex<bool>,
    release_ready: Condvar,
}

impl CloseGate {
    fn enter(&self) {
        *self
            .entered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.entered_ready.notify_all();
        let mut release = self
            .release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*release {
            release = self
                .release_ready
                .wait(release)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn wait_entered(&self) {
        let mut entered = self
            .entered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*entered {
            entered = self
                .entered_ready
                .wait(entered)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn release(&self) {
        *self
            .release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.release_ready.notify_all();
    }
}

/// Gate that keeps the fake packet thread from running until a test opens it.
#[derive(Debug)]
struct StartGate {
    open: Mutex<bool>,
    ready: Condvar,
}

impl StartGate {
    fn open() -> Self {
        Self {
            open: Mutex::new(true),
            ready: Condvar::new(),
        }
    }

    fn hold(&self) {
        *self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
    }

    fn release(&self) {
        *self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.ready.notify_all();
    }

    fn wait(&self) {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*open {
            open = self
                .ready
                .wait(open)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Factory that builds the fakes and can fail at either startup stage.
struct FakeFactory {
    log: Log,
    source: Arc<SourceState>,
    sent: Arc<Mutex<Vec<PacketRecord>>>,
    opened: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    sticky_failed: Arc<AtomicBool>,
    sink_fail_next: Arc<AtomicBool>,
    gate: Arc<StartGate>,
    fail_load: bool,
    fail_open: bool,
    fail_spawn: bool,
    panic_on_close: bool,
    panic_before_loop: bool,
    panic_in_job: bool,
    transform_panic: bool,
    sink_failure_sets_sticky: bool,
    sink_failure_closes_handle: bool,
    close_outcome: CloseOutcome,
    close_gate: Option<Arc<CloseGate>>,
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
            sticky_failed: Arc::new(AtomicBool::new(false)),
            sink_fail_next: Arc::new(AtomicBool::new(false)),
            gate: Arc::new(StartGate::open()),
            fail_load: false,
            fail_open: false,
            fail_spawn: false,
            panic_on_close: false,
            panic_before_loop: false,
            panic_in_job: false,
            transform_panic: false,
            sink_failure_sets_sticky: true,
            sink_failure_closes_handle: false,
            close_outcome: CloseOutcome::Closed,
            close_gate: None,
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

    fn audit_event_log(&self) -> bool {
        false
    }

    fn transform_panic_for_test(&self) -> bool {
        self.transform_panic
    }

    fn packet_thread_hook(&self) -> Box<dyn FnOnce() + Send + 'static> {
        let panic_in_job = self.panic_in_job;
        Box::new(move || {
            if panic_in_job {
                panic!("fake job panic");
            }
        })
    }

    fn spawn(&self, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
        self.log.push("spawn");
        if self.fail_spawn {
            return Err(io::Error::other("fake spawn failure"));
        }
        let gate = Arc::clone(&self.gate);
        let log = self.log.clone();
        let panic_before_loop = self.panic_before_loop;
        std::thread::Builder::new()
            .name("fake-datapath".to_owned())
            .spawn(move || {
                gate.wait();
                if panic_before_loop {
                    panic!("fake pre-loop panic");
                }
                job();
                log.push("thread.exit");
            })
    }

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

    unsafe fn open(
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
        let handle_closed = Arc::new(AtomicBool::new(false));
        let watchdog_close = self.sink_failure_closes_handle.then(|| WatchdogClose {
            handle_closed: Arc::clone(&handle_closed),
            shared_closed: Arc::clone(&self.closed),
            source: Arc::clone(&self.source),
        });
        Ok(OpenedAdapter {
            source: FakeSource {
                state: Arc::clone(&self.source),
                log: self.log.clone(),
            },
            sink: FakeSink {
                log: self.log.clone(),
                sent: Arc::clone(&self.sent),
                fail_next: Arc::clone(&self.sink_fail_next),
                sticky_failed: Arc::clone(&self.sticky_failed),
                sticky_on_failure: self.sink_failure_sets_sticky,
                watchdog_close,
            },
            handle: Arc::new(FakeHandle {
                log: self.log.clone(),
                source: Arc::clone(&self.source),
                closed: handle_closed,
                shared_closed: Arc::clone(&self.closed),
                outcome: self.close_outcome,
                stats: self.stats,
                sticky_failed: Arc::clone(&self.sticky_failed),
                panic_on_close: self.panic_on_close,
                close_gate: self.close_gate.clone(),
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

/// A valid profile whose offset is inert for the test ClientHello: the
/// strategy returns a fail-open plan without touching the packet.
const INERT_TLS_STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 16000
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

const HTTP_STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "http_host_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;

const HTTP_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["http_host_split"]
"#;

fn test_log_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    std::env::temp_dir().join(format!(
        "adpi-production-audit-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn ip_only_config() -> DataPathConfig {
    DataPathConfig {
        config: bundle(HTTP_STRATEGIES, HTTP_DOMAINS),
        install_root: PathBuf::from(r"C:\fake\windivert"),
        log_dir: test_log_dir(),
        learned: None,
    }
}

fn config() -> DataPathConfig {
    DataPathConfig {
        config: bundle(STRATEGIES, DOMAINS),
        install_root: PathBuf::from(r"C:\fake\windivert"),
        log_dir: test_log_dir(),
        learned: None,
    }
}

#[test]
fn the_narrow_inbound_opt_in_reaches_the_production_filter() {
    let inbound = "(inbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin)";
    let mut data_path_config = config();

    let wide = capture_filter(&data_path_config);
    assert!(
        !wide.contains(inbound),
        "the default composition must keep every inbound ACK: {wide}"
    );

    data_path_config.config.service.filter.narrow_inbound = true;
    let narrow = capture_filter(&data_path_config);
    assert_eq!(
        narrow.matches(inbound).count(),
        1,
        "the bundle flag must reach the filter builder exactly once: {narrow}"
    );
    assert!(
        narrow.contains("tcp.SrcPort == 80"),
        "the inbound ports must stay bounded: {narrow}"
    );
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
fn a_transform_fail_open_delivers_the_original_exactly_once() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(
        &factory,
        DataPathConfig {
            config: bundle(INERT_TLS_STRATEGIES, DOMAINS),
            install_root: config().install_root,
            log_dir: test_log_dir(),
            learned: None,
        },
        metrics.clone(),
    )
    .expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("discord.com", 51_515, 1);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_counter(&metrics, "pipeline.fail_open", 1);

    let deadline = Instant::now() + Duration::from_secs(5);
    while !factory
        .sent()
        .iter()
        .any(|packet| packet.bytes == hello.bytes)
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    let sent = factory.sent();
    assert_eq!(
        sent.iter()
            .filter(|packet| packet.bytes == hello.bytes)
            .count(),
        1,
        "the original packet must be delivered exactly once"
    );
    assert_eq!(
        counter(&metrics, "pipeline.fail_open.transform"),
        1,
        "the inert strategy is a transform fail-open"
    );
    assert_eq!(
        counter(&metrics, "adapter.fail_open"),
        1,
        "the delivered original counts once"
    );
    assert_eq!(counter(&metrics, "pipeline.injected"), 0);
    assert_eq!(counter(&metrics, "pipeline.fail_open.failed"), 0);
    drop(data_path);
}

#[test]
fn a_flow_decision_is_written_to_the_rolling_audit_log() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let log_dir = test_log_dir();
    let data_path = start_with_factory(
        &factory,
        DataPathConfig {
            config: bundle(INERT_TLS_STRATEGIES, DOMAINS),
            install_root: config().install_root,
            log_dir: log_dir.clone(),
            learned: None,
        },
        metrics.clone(),
    )
    .expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("discord.com", 51_515, 1);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_sent(&factory, &hello);

    let path = log_dir.join(adpi_win::audit::DEFAULT_LOG_FILE);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut recorded = String::new();
    while Instant::now() < deadline {
        recorded = std::fs::read_to_string(&path).unwrap_or_default();
        if recorded.contains("\"category\":\"decision\"") {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        recorded.contains("\"category\":\"decision\""),
        "the decision must reach {path:?}: {recorded:?}"
    );
    assert!(
        !recorded.contains("discord.com"),
        "the production policy is redacted: {recorded}"
    );

    drop(data_path);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn an_unwritable_audit_log_directory_does_not_drop_the_packet() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let log_dir = test_log_dir();
    let _ = std::fs::remove_dir_all(&log_dir);
    std::fs::write(&log_dir, b"a regular file blocks create_dir_all").expect("blocker file");
    let data_path = start_with_factory(
        &factory,
        DataPathConfig {
            config: bundle(INERT_TLS_STRATEGIES, DOMAINS),
            install_root: config().install_root,
            log_dir: log_dir.clone(),
            learned: None,
        },
        metrics.clone(),
    )
    .expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("discord.com", 51_515, 2);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_sent(&factory, &hello);

    assert_eq!(
        factory
            .sent()
            .iter()
            .filter(|packet| packet.bytes == hello.bytes)
            .count(),
        1,
        "a failed audit write must keep the fail-open delivery exactly once"
    );
    assert_eq!(counter(&metrics, "pipeline.fail_open"), 1);
    // The hook publishes the failure, so an operator sees a broken audit path
    // in status instead of silently losing records.
    wait_for_counter(&metrics, adpi_win::audit::AUDIT_FAILURE_METRIC, 1);
    assert!(
        data_path.control().is_open(),
        "a failed audit write must not close the data path"
    );

    drop(data_path);
    let _ = std::fs::remove_file(&log_dir);
}

#[cfg(debug_assertions)]
#[test]
fn a_transform_panic_fails_open_with_exactly_one_original_send() {
    let mut factory = FakeFactory::new();
    factory.transform_panic = true;
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("discord.com", 51_515, 1);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_counter(&metrics, "pipeline.fail_open.transform_panic", 1);

    let deadline = Instant::now() + Duration::from_secs(5);
    while !factory
        .sent()
        .iter()
        .any(|packet| packet.bytes == hello.bytes)
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    let sent = factory.sent();
    assert_eq!(
        sent.iter()
            .filter(|packet| packet.bytes == hello.bytes)
            .count(),
        1,
        "a panicking transform must deliver the original exactly once"
    );
    assert_eq!(
        counter(&metrics, "pipeline.fail_open.transform_panic"),
        1,
        "the panic is counted as a transform fail-open, not retried"
    );
    assert_eq!(
        counter(&metrics, "pipeline.fail_open.transform"),
        0,
        "a panic is not an inert transform fail-open"
    );
    assert_eq!(counter(&metrics, "pipeline.fail_open"), 1);
    assert_eq!(counter(&metrics, "adapter.fail_open"), 1);
    assert_eq!(counter(&metrics, "pipeline.injected"), 0);
    assert_eq!(counter(&metrics, "pipeline.fail_open.failed"), 0);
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
fn a_failed_close_keeps_the_loader_alive_and_stays_observable() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    assert!(!data_path.is_failed());
    data_path.stop();

    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Failed));
    assert!(data_path.is_failed());
    assert!(
        matches!(data_path.pause(), Err(DataPathError::CloseFailed)),
        "a failed close must not look like a normal stop"
    );
    assert!(matches!(
        data_path.resume(),
        Err(DataPathError::CloseFailed)
    ));

    data_path.stop();
    data_path.stop();

    let entries = factory.log.snapshot();
    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(
        !entries.iter().any(|entry| entry == "loader.drop"),
        "a failed close must not release the module under a live recv: {entries:?}"
    );
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Failed));
}

#[test]
fn a_packet_thread_close_failure_is_sticky_and_blocks_release() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    // The packet thread exits through a source error and closes the handle
    // itself; that close is the first one and fails.
    factory.source.fail_terminal();
    factory.log.wait_for("thread.exit");

    assert!(data_path.control().is_failed());
    assert_eq!(
        data_path.control().close_outcome(),
        Some(CloseOutcome::Failed)
    );

    data_path.stop();

    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "stop must use the sticky failed outcome, not its own AlreadyClosed"
    );
    assert!(data_path.is_failed());
}

#[test]
fn a_spawn_failure_releases_the_adapter_and_the_loader() {
    let mut factory = FakeFactory::new();
    factory.fail_spawn = true;

    let error = start_with_factory(&factory, config(), LocalMetrics::new())
        .expect_err("a failed spawn must fail the start");

    assert!(matches!(error, DataPathError::Thread(_)));
    let entries = factory.log.snapshot();
    assert!(
        !entries.iter().any(|entry| entry == "thread.exit"),
        "no packet thread may survive a failed spawn: {entries:?}"
    );
    assert!(
        index_of(&factory.log, "adapter.close") < index_of(&factory.log, "loader.drop"),
        "the adapter must stop before the loader is released: {entries:?}"
    );
}

#[test]
fn a_source_error_closes_the_handle_and_restores_the_direct_path() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory.source.fail_terminal();
    factory.log.wait_for("thread.exit");

    assert_eq!(factory.log.count("adapter.close"), 1);
    assert_eq!(factory.log.count("sink.send"), 0);
    assert!(!data_path.control().is_open());
    assert!(data_path.control().is_stopping());
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Closed));
    assert!(!data_path.is_failed());

    data_path.stop();
    assert_eq!(factory.log.count("loader.drop"), 1);
}

#[test]
fn a_paused_pipeline_forwards_queued_packets_direct() {
    let factory = FakeFactory::new();
    factory.gate.hold();
    let metrics = LocalMetrics::new();
    let mut data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");

    data_path.pause().expect("pause before the packet arrives");
    let packet = generate::tls_client_hello("discord.com", 1);
    factory.source.push(packet.clone());
    factory.gate.release();

    let deadline = Instant::now() + Duration::from_secs(5);
    while metrics.snapshot().counters.get("pipeline.direct") != Some(&1)
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    let sent = factory.sent();
    assert_eq!(sent.len(), 1, "paused traffic must not be split");
    assert_eq!(sent[0].bytes, packet.bytes);
    assert_eq!(metrics.snapshot().counters.get("pipeline.direct"), Some(&1));
    assert_eq!(
        metrics.snapshot().counters.get("pipeline.injected"),
        None,
        "pause must not inject a transformation"
    );

    data_path.stop();
}

#[test]
fn an_exact_allow_is_removed_by_its_own_exclusion() {
    let domains = r#"version = 1

[[rules]]
pattern = "api.example.com"
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["api.example.com"]
"#;

    let policy = build_runtime_policy(&bundle(STRATEGIES, domains)).expect("policy builds");

    assert!(policy.candidates.is_empty());
    assert!(
        policy
            .skipped_rules
            .iter()
            .any(|rule| rule.contains("api.example.com")),
        "the excluded allow must be reported: {:?}",
        policy.skipped_rules
    );
}

#[test]
fn a_wildcard_exclude_removes_a_matching_subdomain_allow() {
    let domains = r#"version = 1

[[rules]]
pattern = "api.doubleclick.net"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.doubleclick.net"
action = "exclude"
"#;

    let policy = build_runtime_policy(&bundle(STRATEGIES, domains)).expect("policy builds");

    assert!(
        policy.candidates.is_empty(),
        "a wildcard exclude must win over a subdomain allow"
    );
}

#[test]
fn an_exact_exclude_removes_an_earlier_allow() {
    let domains = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "discord.com"
action = "exclude"
"#;

    let policy = build_runtime_policy(&bundle(STRATEGIES, domains)).expect("policy builds");

    assert!(policy.candidates.is_empty());
}

#[test]
fn an_unrelated_exclude_keeps_other_allow_entries() {
    let domains = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "example.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "*.doubleclick.net"
action = "exclude"
"#;

    let policy = build_runtime_policy(&bundle(STRATEGIES, domains)).expect("policy builds");

    let kept = |name: &str| {
        policy
            .candidates
            .contains_key(&adpi_model::DomainName::parse(name).expect("valid domain"))
    };
    assert!(kept("discord.com"));
    assert!(kept("example.com"));
}

#[test]
fn a_recoverable_source_error_keeps_capture_alive() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory.source.fail_next(DivertError::Overloaded);
    let packet = generate::tcp_packet(443, 1, 0x18, b"hello");
    factory.source.push(packet.clone());

    let deadline = Instant::now() + Duration::from_secs(5);
    while factory.sent().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        1,
        "the packet after the error must be processed"
    );
    assert_eq!(sent[0].bytes, packet.bytes);
    assert!(
        data_path.close_outcome().is_none(),
        "a recoverable source error must not close the handle"
    );
    assert!(!data_path.control().is_stopping());
    assert_eq!(factory.log.count("adapter.close"), 0);
    assert_eq!(
        metrics.snapshot().counters.get("pipeline.source_errors"),
        Some(&1)
    );
    drop(data_path);
}

#[test]
fn a_panic_in_the_packet_loop_is_fatal_and_closes_the_handle() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory.source.panic_next();
    factory.log.wait_for("thread.exit");

    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(!data_path.control().is_open());
    assert!(data_path.control().is_stopping());
    assert!(data_path.is_failed(), "a panic must be a fatal signal");
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Closed));

    data_path.stop();
    assert_eq!(factory.log.count("loader.drop"), 1);
    data_path.stop();
    assert_eq!(factory.log.count("loader.drop"), 1);
}

#[test]
fn the_data_path_exposes_the_policy_skip_list() {
    let factory = FakeFactory::new();
    let domains = r#"version = 1

[[rules]]
pattern = "api.example.com"
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["api.example.com"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(STRATEGIES, domains);

    let data_path =
        start_with_factory(&factory, data_path_config, LocalMetrics::new()).expect("start");

    let policy = data_path.policy();
    assert!(
        policy
            .skipped_rules
            .iter()
            .any(|rule| rule.contains("api.example.com")),
        "the excluded allow must be visible in the policy snapshot: {:?}",
        policy.skipped_rules
    );
    assert!(policy.candidates.is_empty());

    let control = data_path.control();
    let snapshot = control.policy_snapshot();
    assert_eq!(snapshot.skipped_rules, policy.skipped_rules);
    assert_eq!(snapshot.version, None);
    control.set_policy_snapshot_version(Some(5));
    let snapshot = control.policy_snapshot();
    assert_eq!(snapshot.version, Some(5));
    assert_eq!(snapshot.skipped_rules, policy.skipped_rules);
    drop(data_path);
}

#[test]
fn a_single_recv_failure_is_recoverable() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory.source.fail_next(DivertError::Recv { code: 5 });
    let packet = generate::tcp_packet(443, 1, 0x18, b"hello");
    factory.source.push(packet.clone());

    let deadline = Instant::now() + Duration::from_secs(5);
    while factory.sent().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        1,
        "the packet after the recv error must be processed"
    );
    assert_eq!(sent[0].bytes, packet.bytes);
    assert!(data_path.close_outcome().is_none());
    assert!(!data_path.control().is_stopping());
    assert_eq!(factory.log.count("adapter.close"), 0);
    assert_eq!(
        metrics.snapshot().counters.get("pipeline.source_errors"),
        Some(&1)
    );
    drop(data_path);
}

#[test]
fn a_sticky_adapter_close_failure_cannot_be_hidden_by_already_closed() {
    let factory = FakeFactory::new();
    factory.sticky_failed.store(true, Ordering::SeqCst);
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.stop();

    assert!(data_path.is_failed());
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Failed));
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "a sticky adapter failure must keep the loader alive"
    );

    data_path.stop();
    assert!(!factory
        .log
        .snapshot()
        .iter()
        .any(|entry| entry == "loader.drop"));

    factory.source.close();
    factory.log.wait_for("thread.exit");
}

#[test]
fn a_sink_error_after_an_internal_close_failure_stops_the_loop() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::AlreadyClosed;
    factory.sink_fail_next.store(true, Ordering::SeqCst);
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory
        .source
        .push(generate::tcp_packet(443, 1, 0x18, b"hello"));
    factory.log.wait_for("thread.exit");

    assert_eq!(factory.log.count("sink.error"), 1);
    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(data_path.is_failed());
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Failed));
    assert!(data_path.control().is_stopping());

    data_path.stop();
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "an internal failed close must stay terminal and keep the loader alive"
    );
}

#[test]
fn a_panicking_close_is_fatal_and_never_releases_the_loader() {
    let mut factory = FakeFactory::new();
    factory.panic_on_close = true;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.stop();

    assert!(data_path.is_failed());
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Failed));
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "a panicking close must leak the loader instead of releasing it"
    );

    // Release the blocked recv so the intentionally leaked thread can finish.
    factory.source.close();
    factory.log.wait_for("thread.exit");

    data_path.stop();
    assert!(!factory
        .log
        .snapshot()
        .iter()
        .any(|entry| entry == "loader.drop"));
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

/// Builds a valid QUIC Initial capture carrying `sni` as an outbound datagram.
fn quic_capture(sni: &str) -> PacketRecord {
    const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
    const SERVER_IP: [u8; 4] = [198, 51, 100, 20];

    let payload = vec![0u8; 1200];
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&CLIENT_IP);
    bytes[16..20].copy_from_slice(&SERVER_IP);
    let header = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header.to_be_bytes());
    bytes[20..22].copy_from_slice(&51_515u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&443u16.to_be_bytes());
    bytes[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    bytes[28..].copy_from_slice(&payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&CLIENT_IP);
    pseudo.extend_from_slice(&SERVER_IP);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&bytes[20..]);
    let checksum = checksum16(&pseudo);
    let checksum = if checksum == 0 { u16::MAX } else { checksum };
    bytes[26..28].copy_from_slice(&checksum.to_be_bytes());

    let placeholder = PacketRecord::new(bytes, PacketAddr::outbound());
    let view = PacketView::parse(&placeholder.bytes, &placeholder.addr)
        .expect("placeholder datagram parses");
    let profile = QuicFakeProfile::new(DomainName::parse(sni).expect("valid SNI"), 3, 1)
        .expect("valid fake profile");
    let fakes = fake_initial(&view, &profile);
    assert_eq!(fakes.len(), 1);
    PacketRecord::new(fakes[0].bytes.clone(), PacketAddr::outbound())
}

/// Service document with the opt-in QUIC switches and fake section.
fn quic_service(ttl: u32, repeats: u32, host: &str) -> String {
    format!(
        "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = true\nquic = true\nports = [80, 443]\n\n[quic]\nenabled = true\n\n[quic.fake]\nfake_host = \"{host}\"\nttl = {ttl}\nrepeats = {repeats}\n"
    )
}

#[test]
fn quic_policy_is_built_only_from_a_complete_opt_in() {
    let bundle = ConfigBundle::from_toml_strs(
        &quic_service(4, 2, "decoy.example.org"),
        DOMAINS,
        STRATEGIES,
    )
    .expect("quic service parses");
    let policy = build_runtime_policy(&bundle).expect("quic policy builds");
    assert!(
        policy.pipeline.quic.is_some(),
        "build_runtime_policy must put the opt-in settings into PipelineConfig"
    );
    let quic = policy.quic.as_ref().expect("QUIC is enabled");
    let fake = quic.fake.as_ref().expect("QUIC fake is enabled");
    assert_eq!(fake.fake_host().as_str(), "decoy.example.org");
    assert_eq!(fake.ttl(), 4);
    assert_eq!(fake.repeats(), 2);
    assert!(
        quic.allowlist
            .candidates_for(&DomainName::parse("discord.com").expect("valid domain"))
            .is_some(),
        "the TCP allowlist is the UDP allowlist"
    );
    assert!(quic
        .allowlist
        .candidates_for(&DomainName::parse("example.net").expect("valid domain"))
        .is_none());
}

#[test]
fn voice_runtime_policy_reaches_the_udp_pipeline_config() {
    let service = "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = true\nquic = false\nports = [80, 443]\n\n[voice]\nenabled = true\n\n[voice.fake]\nttl = 3\nrepeats = 6\n";
    let bundle =
        ConfigBundle::from_toml_strs(service, DOMAINS, STRATEGIES).expect("voice service parses");
    let policy = build_runtime_policy(&bundle).expect("voice policy builds");
    let udp = policy.quic.as_ref().expect("voice enables the UDP config");
    assert!(udp.fake.is_none(), "QUIC stays off");
    let voice = udp.voice.expect("voice profile");
    assert_eq!(voice.ttl(), 3);
    assert_eq!(voice.repeats(), 6);
}
#[test]
fn quic_runtime_policy_reaches_the_pipeline_udp_branch() {
    let bundle = ConfigBundle::from_toml_strs(
        &quic_service(4, 2, "decoy.example.org"),
        DOMAINS,
        STRATEGIES,
    )
    .expect("quic service parses");
    let policy = build_runtime_policy(&bundle).expect("quic policy builds");

    let capture = quic_capture("discord.com");
    let original = capture.clone();
    let mut pipeline = Pipeline::new(
        policy.pipeline,
        FakePacketSource::new([capture]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("packet is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 3, "two fakes and the original");
    for fake in &sent[..2] {
        assert!(fake.addr.impostor, "fakes must be impostor packets");
        let view = PacketView::parse(&fake.bytes, &fake.addr).expect("fake parses");
        assert_eq!(view.ipv4().ttl, 4);
        let initial =
            parse_quic_initial(view.udp().expect("fake is UDP").payload).expect("fake decrypts");
        assert_eq!(initial.sni.as_deref(), Some("decoy.example.org"));
    }
    assert_eq!(sent[2], original, "the original datagram is delivered last");
}

#[test]
fn an_incomplete_or_malformed_quic_section_leaves_udp_direct() {
    let disabled = ConfigBundle::from_toml_strs("version = 1\n", DOMAINS, STRATEGIES)
        .expect("default service parses");
    assert!(build_runtime_policy(&disabled)
        .expect("default policy builds")
        .quic
        .is_none());

    for service in [
        quic_service(9, 2, "decoy.example.org"),
        quic_service(4, 0, "decoy.example.org"),
        quic_service(4, 2, "not a domain"),
    ] {
        let bundle = ConfigBundle::from_toml_strs(&service, DOMAINS, STRATEGIES)
            .expect("invalid values still parse");
        let policy = build_runtime_policy(&bundle).expect("runtime policy stays fail-closed");
        assert!(
            policy.quic.is_none() && policy.pipeline.quic.is_none(),
            "a malformed QUIC profile must leave UDP direct"
        );
    }

    let missing_fake = ConfigBundle::from_toml_strs(
        "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = true\nquic = true\nports = [80, 443]\n\n[quic]\nenabled = true\n",
        DOMAINS,
        STRATEGIES,
    )
    .expect("missing fake section parses");
    assert!(build_runtime_policy(&missing_fake)
        .expect("policy builds")
        .quic
        .is_none());
}

#[test]
fn shipped_config_builds_the_fake_tls_profile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let service =
        std::fs::read_to_string(root.join("config/service.toml")).expect("service.toml reads");
    let domains =
        std::fs::read_to_string(root.join("config/domains.toml")).expect("domains.toml reads");
    let strategies = std::fs::read_to_string(root.join("config/strategies.toml"))
        .expect("strategies.toml reads");
    let bundle = ConfigBundle::from_toml_strs(&service, &domains, &strategies)
        .expect("shipped configuration parses");
    let policy = build_runtime_policy(&bundle).expect("shipped configuration builds");
    assert!(
        policy.skipped_rules.is_empty(),
        "every shipped rule must be representable: {:?}",
        policy.skipped_rules
    );
    assert!(policy.rule_counts().exact > 0);
    let quic_policy = policy
        .quic
        .as_ref()
        .expect("the shipped configuration enables the UDP branch for voice");
    assert!(
        quic_policy.fake.is_none(),
        "the shipped configuration must not enable QUIC"
    );
    assert!(
        quic_policy.voice.is_some(),
        "the shipped configuration enables Discord voice"
    );

    let id = adpi_model::StrategyId::new("tls_fake_sni");
    let strategy = policy
        .pipeline
        .strategy(&id)
        .expect("the shipped fake TLS strategy is built");
    match &strategy.profile {
        adpi_strategies::StrategyProfile::FakeTls(profile) => {
            assert_eq!(profile.ttl(), 8);
            // A/B 2026-12-08: две копии дают тот же результат без лишних
            // дублей.
            assert_eq!(profile.repeats(), 2);
            assert_eq!(profile.seq_offset(), 1000);
            assert_eq!(profile.split_at(), 1);
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn learning_enables_passive_failover_and_the_observing_timeout() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let service =
        std::fs::read_to_string(root.join("config/service.toml")).expect("service.toml reads");
    let domains =
        std::fs::read_to_string(root.join("config/domains.toml")).expect("domains.toml reads");
    let strategies = std::fs::read_to_string(root.join("config/strategies.toml"))
        .expect("strategies.toml reads");
    let mut bundle = ConfigBundle::from_toml_strs(&service, &domains, &strategies)
        .expect("shipped configuration parses");

    let policy = build_runtime_policy(&bundle).expect("shipped configuration builds");
    assert!(
        policy.selection.passive_failover,
        "P4 enables passive failover for allowlist rules by default"
    );
    assert_eq!(
        policy.pipeline.handshake_outcome_timeout,
        Some(std::time::Duration::from_secs(10)),
        "the passive path observes a silent handshake after its bound"
    );

    // An explicit legacy off switch still wins, and the timeout follows it.
    bundle.service.limits.passive_failover = Some(false);
    let policy = build_runtime_policy(&bundle).expect("legacy off builds");
    assert!(!policy.selection.passive_failover);
    assert_eq!(policy.pipeline.handshake_outcome_timeout, None);
}

#[test]
fn a_learning_kill_switch_disables_the_policy_without_a_legacy_key() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let service =
        std::fs::read_to_string(root.join("config/service.toml")).expect("service.toml reads");
    let domains =
        std::fs::read_to_string(root.join("config/domains.toml")).expect("domains.toml reads");
    let strategies = std::fs::read_to_string(root.join("config/strategies.toml"))
        .expect("strategies.toml reads");
    let mut bundle = ConfigBundle::from_toml_strs(&service, &domains, &strategies)
        .expect("configuration parses");
    bundle.service.learning.passive_failover = false;
    bundle.service.limits.passive_failover = None;

    let policy = build_runtime_policy(&bundle).expect("kill-switch configuration builds");
    assert!(!policy.selection.passive_failover);
    assert_eq!(policy.pipeline.handshake_outcome_timeout, None);
}

#[test]
fn adaptive_mode_keeps_the_observed_handshake_deadline() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let service =
        std::fs::read_to_string(root.join("config/service.toml")).expect("service.toml reads");
    let domains =
        std::fs::read_to_string(root.join("config/domains.toml")).expect("domains.toml reads");
    let strategies = std::fs::read_to_string(root.join("config/strategies.toml"))
        .expect("strategies.toml reads");
    let mut bundle = ConfigBundle::from_toml_strs(&service, &domains, &strategies)
        .expect("configuration parses");
    bundle.service.limits.auto_switch = true;

    let policy = build_runtime_policy(&bundle).expect("adaptive configuration builds");
    assert_eq!(
        policy.pipeline.handshake_outcome_timeout,
        Some(std::time::Duration::from_secs(10)),
        "the bound is stored and the controller gates it at read time"
    );
}
#[test]
fn fake_tls_optional_parameters_default_to_one_fake_without_split() {
    const STRATEGY: &str = "version = 1

[[strategies]]
id = \"tls_fake_sni\"\nenabled = true\nrisk = \"medium\"\ncost = 20\n\n[strategies.parameters]\nfake_host = \"www.google.com\"\nttl = 8\n";
    const DOMAIN: &str = "version = 1
\n[[rules]]\npattern = \"discord.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_fake_sni\"]\n";
    let bundle = ConfigBundle::from_toml_strs("version = 1\n", DOMAIN, STRATEGY)
        .expect("minimal configuration parses");
    let policy = build_runtime_policy(&bundle).expect("minimal configuration builds");
    let id = adpi_model::StrategyId::new("tls_fake_sni");
    let strategy = policy.pipeline.strategy(&id).expect("strategy is built");
    match &strategy.profile {
        adpi_strategies::StrategyProfile::FakeTls(profile) => {
            assert_eq!(profile.repeats(), 1);
            assert_eq!(profile.seq_offset(), 0);
            assert_eq!(profile.split_at(), 0);
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn runtime_policy_maps_limits_into_the_selector_and_budget() {
    let service = r#"version = 1

[limits]
start_mode = "demand"
auto_switch = false
passive_failover = true
passive_failover_timeout_secs = 3
updates = { mode = "disabled", source = "github_releases" }
max_switches_per_domain_per_hour = 2
min_dwell_seconds = 7
handshake_budget_micros = 900
"#;
    let bundle = ConfigBundle::from_toml_strs(service, DOMAINS, STRATEGIES).expect("bundle parses");

    let policy = build_runtime_policy(&bundle).expect("policy builds");

    assert_eq!(policy.selection.max_switches_per_domain_per_hour, 2);
    assert!(
        policy.selection.passive_failover,
        "the opt-in must be threaded from service.limits into the selector policy"
    );
    assert_eq!(
        policy.pipeline.handshake_outcome_timeout,
        Some(Duration::from_secs(3)),
        "the passive outcome bound must be threaded into the pipeline"
    );
    assert_eq!(
        policy.selection.min_dwell,
        Duration::from_secs(60),
        "selection_policy clamps the unsafe 7 s dwell to the 60 s safety floor"
    );
    assert_eq!(policy.pipeline.handshake_budget, Duration::from_micros(900));

    let service_off = service.replace("passive_failover = true", "passive_failover = false");
    let bundle_off =
        ConfigBundle::from_toml_strs(&service_off, DOMAINS, STRATEGIES).expect("bundle parses");
    let policy_off = build_runtime_policy(&bundle_off).expect("policy builds");
    assert_eq!(
        policy_off.pipeline.handshake_outcome_timeout, None,
        "with the flag off the pipeline keeps flow_ttl and the previous Timeout timing"
    );
}

#[test]
fn runtime_policy_represents_a_wildcard_allow_instead_of_skipping_it() {
    let domains = r#"version = 1

[[rules]]
pattern = "*.doubleclick.net"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = bundle(STRATEGIES, domains);

    let policy = build_runtime_policy(&bundle).expect("wildcard allow is not fatal");

    assert!(
        policy.skipped_rules.is_empty(),
        "a wildcard allow is representable: {:?}",
        policy.skipped_rules
    );
    assert!(
        policy.candidates.is_empty(),
        "the exact map keeps exact rules only"
    );
    assert_eq!(policy.rule_counts().suffix, 1);
    let rules = policy.rule_candidates();
    let subdomain = DomainName::parse("cdn.doubleclick.net").expect("valid domain");
    assert!(rules.candidates_for(&subdomain).is_some());
    let apex = DomainName::parse("doubleclick.net").expect("valid domain");
    assert!(
        rules.candidates_for(&apex).is_none(),
        "a wildcard never matches the bare suffix"
    );
}

#[test]
fn runtime_policy_counts_suffix_and_ipv4_rules() {
    let domains = r#"version = 1

[[rules]]
pattern = "*.example.com"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "203.0.113.0/24"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, domains)).expect("policy builds");

    assert_eq!(
        policy.rule_counts(),
        RuleCounts {
            exact: 0,
            suffix: 1,
            ipv4: 1,
        }
    );
    assert!(
        policy.skipped_rules.is_empty(),
        "both kinds are representable: {:?}",
        policy.skipped_rules
    );
}

#[test]
fn a_wildcard_allow_transforms_subdomains_but_not_the_apex() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let domains = r#"version = 1

[[rules]]
pattern = "*.discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(STRATEGIES, domains);
    let data_path = start_with_factory(&factory, data_path_config, metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("cdn.discord.com", 51_720, 1);
    factory.source.push(syn);
    factory.source.push(hello);
    wait_for_counter(&metrics, "pipeline.injected", 1);

    let (syn, hello) = tls_flow("discord.com", 51_721, 2);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_sent(&factory, &hello);
    assert_eq!(
        counter(&metrics, "pipeline.injected"),
        1,
        "the bare suffix must stay direct"
    );

    drop(data_path);
}

#[test]
fn an_ipv4_cidr_rule_decides_a_flow_without_a_domain() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let domains = r#"version = 1

[[rules]]
pattern = "198.51.100.0/24"
action = "allow"
strategy_candidates = ["http_host_split"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(HTTP_STRATEGIES, domains);
    let data_path = start_with_factory(&factory, data_path_config, metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, data) = ip_only_flow(51_722, 1);
    factory.source.push(syn);
    factory.source.push(data);

    wait_for_counter(&metrics, "pipeline.injected", 1);
    let status = data_path.control().selection_status();
    let row = status
        .domains
        .iter()
        .find(|row| row.domain.as_str() == "ip-198.51.100.20")
        .unwrap_or_else(|| {
            panic!(
                "status must show the IPv4 rule display key: {:?}",
                status
                    .domains
                    .iter()
                    .map(|row| row.domain.as_str())
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(
        row.ipv4,
        Some("198.51.100.20".parse().expect("IPv4")),
        "the additive ipv4 field must mark the row as an IPv4 rule"
    );

    drop(data_path);
}

#[test]
fn sni_wins_over_an_ipv4_rule() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let domains = r#"version = 1

[[rules]]
pattern = "198.51.100.0/24"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(STRATEGIES, domains);
    let data_path = start_with_factory(&factory, data_path_config, metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    // The SNI names a domain with no rule. If the pipeline ignored it and fell
    // back to the destination CIDR, this ClientHello would be split.
    let (syn, hello) = tls_flow("unlisted.example.net", 51_723, 1);
    factory.source.push(syn);
    factory.source.push(hello.clone());
    wait_for_sent(&factory, &hello);

    assert_eq!(counter(&metrics, "pipeline.injected"), 0);
    let status = data_path.control().selection_status();
    assert!(
        !status
            .domains
            .iter()
            .any(|row| row.domain.as_str().starts_with("ip-")),
        "a known SNI must not create an IPv4 rule key"
    );

    drop(data_path);
}

#[test]
fn a_resolver_observation_wins_over_an_ipv4_rule() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let domains = r#"version = 1

[[rules]]
pattern = "198.51.100.0/24"
action = "allow"
strategy_candidates = ["http_host_split"]

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["http_host_split"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(HTTP_STRATEGIES, domains);
    let data_path = start_with_factory(&factory, data_path_config, metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    assert!(control.observe_dns(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse("discord.com").expect("valid domain"),
        Duration::from_secs(60),
    ));

    let (syn, data) = ip_only_flow(51_724, 1);
    factory.source.push(syn);
    factory.source.push(data);
    wait_for_counter(&metrics, "pipeline.injected", 1);

    let status = control.selection_status();
    assert!(
        status
            .domains
            .iter()
            .any(|row| row.domain.as_str() == "discord.com"),
        "the resolver domain must own the decision"
    );
    assert!(
        !status
            .domains
            .iter()
            .any(|row| row.domain.as_str().starts_with("ip-")),
        "the IPv4 rule must not run when the resolver knows the domain"
    );

    drop(data_path);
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

#[test]
fn a_failed_policy_rollback_never_releases_the_loader() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let bad_strategies = STRATEGIES.replace("split_offset = 1", "split_offset = 0");
    let mut data_path_config = config();
    data_path_config.config = bundle(&bad_strategies, DOMAINS);

    let error = start_with_factory(&factory, data_path_config, LocalMetrics::new())
        .expect_err("a failed rollback close must fail the start");

    assert!(
        matches!(error, DataPathError::CloseFailed),
        "the fatal rollback must be observable, got {error:?}"
    );
    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "a failed rollback close must leak the loader: {:?}",
        factory.log.snapshot()
    );
    assert!(!factory
        .log
        .snapshot()
        .iter()
        .any(|entry| entry == "pipeline.recv"));
}

#[test]
fn a_sticky_failure_in_the_spawn_rollback_never_releases_the_loader() {
    let mut factory = FakeFactory::new();
    factory.fail_spawn = true;
    factory.sticky_failed.store(true, Ordering::SeqCst);

    let error = start_with_factory(&factory, config(), LocalMetrics::new())
        .expect_err("a sticky rollback failure must fail the start");

    assert!(
        matches!(error, DataPathError::CloseFailed),
        "the sticky rollback must be fatal, got {error:?}"
    );
    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(
        !factory
            .log
            .snapshot()
            .iter()
            .any(|entry| entry == "loader.drop"),
        "a sticky rollback failure must leak the loader: {:?}",
        factory.log.snapshot()
    );
}

#[test]
fn a_thread_panic_before_the_loop_is_fatal_but_releases_the_loader() {
    let mut factory = FakeFactory::new();
    factory.panic_before_loop = true;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");

    data_path.stop();

    assert!(
        data_path.is_failed(),
        "a join error must not look like a normal stop"
    );
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Closed));
    assert_eq!(factory.log.count("loader.drop"), 1);
}

#[test]
fn stop_clears_pause_even_after_a_failed_close() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    data_path.pause().expect("pause");
    assert!(data_path.is_paused());

    data_path.stop();

    assert!(
        !data_path.is_paused(),
        "a stopped data path must not report maintenance mode"
    );
    assert!(data_path.is_failed());

    factory.source.close();
    factory.log.wait_for("thread.exit");
}

#[test]
fn a_sink_error_without_a_sticky_failure_keeps_capture_alive() {
    let mut factory = FakeFactory::new();
    factory.sink_failure_sets_sticky = false;
    factory.sink_fail_next.store(true, Ordering::SeqCst);
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");

    factory
        .source
        .push(generate::tcp_packet(443, 1, 0x18, b"first"));
    factory.log.wait_for("sink.error");

    let second = generate::tcp_packet(443, 2, 0x18, b"second");
    factory.source.push(second.clone());

    let deadline = Instant::now() + Duration::from_secs(5);
    while factory.sent().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let sent = factory.sent();
    assert_eq!(sent.len(), 1, "the next packet must be processed");
    assert_eq!(sent[0].bytes, second.bytes);
    assert_eq!(
        factory.log.count("adapter.close"),
        0,
        "a sink error without a sticky close failure must not close the handle"
    );
    assert!(!data_path.control().is_stopping());
    assert!(data_path.close_outcome().is_none());
    drop(data_path);
}

#[test]
fn a_successful_watchdog_close_stops_the_loop_instead_of_spinning() {
    let mut factory = FakeFactory::new();
    factory.sink_failure_sets_sticky = false;
    factory.sink_failure_closes_handle = true;
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    // Open the flow and let the SYN go direct, so the only later send is the
    // split output queued by the reassembled ClientHello.
    let syn = generate::tcp_packet(443, 1, 0x02, b"");
    factory.source.push(syn.clone());
    wait_for_sent(&factory, &syn);

    let payload = generate::tls_client_hello_payload("discord.com");
    let split = 8usize;
    let first = generate::tcp_packet(443, 2, 0x18, &payload[..split]);
    let second = generate::tcp_packet(
        443,
        2 + u32::try_from(split).expect("split fits in u32"),
        0x18,
        &payload[split..],
    );
    factory.sink_fail_next.store(true, Ordering::SeqCst);
    factory.source.push(first);
    factory.source.push(second);

    // The first send after the held ClientHello is a pending split output. The
    // fake watchdog closes the handle successfully, so only is_open turns
    // false; close_failed_sticky stays false. Without the is_open check the
    // loop resends the same output forever and never reaches thread.exit.
    factory.log.wait_for("sink.error");
    factory.log.wait_for("thread.exit");

    assert!(
        data_path.is_failed(),
        "a watchdog close that strands a pending output must be reported as a failed close"
    );
    assert_eq!(
        data_path.close_outcome(),
        Some(CloseOutcome::AlreadyClosed),
        "the already closed handle is recorded, not overwritten as a clean stop"
    );
    assert_eq!(
        counter(&metrics, "pipeline.delivery.dropped"),
        2,
        "both split outputs stay undelivered and are counted once"
    );
}

#[test]
fn a_panic_inside_the_job_body_is_fatal_and_closes_the_handle() {
    let mut factory = FakeFactory::new();
    factory.panic_in_job = true;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");

    factory.log.wait_for("thread.exit");

    assert_eq!(factory.log.count("adapter.close"), 1);
    assert!(!data_path.control().is_open());
    assert!(data_path.is_failed());
    assert!(data_path.control().is_stopping());
    assert_eq!(data_path.close_outcome(), Some(CloseOutcome::Closed));

    data_path.stop();
    assert_eq!(factory.log.count("loader.drop"), 1);
}

#[test]
fn a_normal_close_in_progress_is_visible_and_not_fatal() {
    let mut factory = FakeFactory::new();
    let gate = Arc::new(CloseGate::default());
    factory.close_gate = Some(Arc::clone(&gate));
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    let control = data_path.control();
    let closer_control = control.clone();
    let closer = std::thread::spawn(move || closer_control.close());

    gate.wait_entered();
    assert!(
        control.is_closing(),
        "close must expose the in-progress state"
    );
    assert!(!control.is_open());
    assert_eq!(control.close_outcome(), None);
    assert!(
        !control.is_failed(),
        "a normal close in progress must not be fatal"
    );

    let poll_control = control.clone();
    let poll_stop = Arc::new(AtomicBool::new(false));
    let poll_stop_flag = Arc::clone(&poll_stop);
    let fatal_window = Arc::new(AtomicBool::new(false));
    let fatal_window_flag = Arc::clone(&fatal_window);
    let poller = std::thread::spawn(move || {
        while !poll_stop_flag.load(Ordering::SeqCst) {
            if !poll_control.is_open()
                && !poll_control.is_closing()
                && poll_control.close_outcome().is_none()
            {
                fatal_window_flag.store(true, Ordering::SeqCst);
            }
            std::thread::yield_now();
        }
    });

    gate.release();
    let outcome = closer.join().expect("closer joins");
    assert_eq!(outcome, CloseOutcome::Closed);
    assert!(!control.is_closing());
    assert!(!control.is_failed());
    poll_stop.store(true, Ordering::SeqCst);
    poller.join().expect("poller joins");
    assert!(
        !fatal_window.load(Ordering::SeqCst),
        "status must never see closed+not-closing+no-outcome during a normal close"
    );

    data_path.stop();
}

#[test]
fn an_already_closed_first_outcome_is_a_fatal_self_close() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::AlreadyClosed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    let control = data_path.control();

    assert!(!control.is_failed());
    let outcome = control.close();
    assert_eq!(outcome, CloseOutcome::AlreadyClosed);
    assert!(
        control.is_self_closed(),
        "AlreadyClosed without a prior outcome means the adapter closed itself"
    );
    assert!(
        control.is_failed(),
        "a self-close must be a sticky fatal state"
    );
    assert_eq!(control.close_outcome(), Some(CloseOutcome::AlreadyClosed));

    data_path.stop();
}

#[test]
fn pause_cannot_resurrect_maintenance_mode_after_stop() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    let racer = std::thread::spawn(move || {
        let mut last = control.pause();
        while last.is_ok() {
            std::thread::yield_now();
            last = control.pause();
        }
        last
    });
    std::thread::sleep(std::time::Duration::from_millis(20));

    data_path.stop();
    let last = racer.join().expect("pause racer must finish");

    assert!(
        matches!(
            last,
            Err(DataPathError::Stopped | DataPathError::CloseFailed)
        ),
        "pause after stop must be refused, got {last:?}"
    );
    assert!(
        !data_path.is_paused(),
        "a racing pause must not resurrect maintenance mode"
    );
    assert_eq!(factory.log.count("loader.drop"), 1);
}

fn wait_for_policy_waiter(control: &DataPathControl) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while control.policy_waiter_count() == 0 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(
        control.policy_waiter_count() > 0,
        "the caller did not enter the policy acknowledgement wait"
    );
}

fn wait_for_installed_version(control: &DataPathControl, version: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while control.policy_snapshot().version != Some(version) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        control.policy_snapshot().version,
        Some(version),
        "the packet thread did not install the expected snapshot"
    );
}

#[test]
fn initial_snapshot_version_is_write_once() {
    let factory = FakeFactory::new();
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    control.set_policy_snapshot_version(Some(5));
    assert_eq!(control.policy_snapshot().version, Some(5));

    control.set_policy_snapshot_version(None);
    assert_eq!(
        control.policy_snapshot().version,
        Some(5),
        "a later None must not erase the recorded startup version"
    );
    control.set_policy_snapshot_version(Some(4));
    assert_eq!(
        control.policy_snapshot().version,
        Some(5),
        "an older startup version must not regress the recorded one"
    );

    control
        .replace_policy(replacement_policy(DOMAINS), Some(6))
        .expect("a newer swap publishes");
    control.set_policy_snapshot_version(Some(7));
    assert_eq!(
        control.policy_snapshot().version,
        Some(5),
        "the startup setter must not rewrite a newer pending snapshot"
    );

    factory
        .source
        .push(generate::tcp_packet(443, 90, 0x18, b"wake"));
    wait_for_installed_version(&control, 6);
    control.set_policy_snapshot_version(Some(1));
    assert_eq!(
        control.policy_snapshot().version,
        Some(6),
        "the startup setter is ignored after the first swap"
    );

    drop(data_path);
}

#[test]
fn stale_policy_version_cannot_replace_a_newer_desired_snapshot() {
    let factory = FakeFactory::new();
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(3));

    let policy = replacement_policy(DOMAINS);
    assert!(matches!(
        control.replace_policy(policy.clone(), Some(3)),
        Err(DataPathError::StaleVersion)
    ));
    assert!(matches!(
        control.replace_policy(policy.clone(), Some(2)),
        Err(DataPathError::StaleVersion)
    ));
    assert!(matches!(
        control.replace_policy(policy.clone(), None),
        Err(DataPathError::StaleVersion)
    ));
    assert_eq!(control.policy_snapshot().version, Some(3));

    control
        .replace_policy(policy.clone(), Some(4))
        .expect("a newer version publishes");
    assert!(matches!(
        control.replace_policy(policy, Some(3)),
        Err(DataPathError::StaleVersion)
    ));
    assert_eq!(
        control.policy_snapshot().version,
        Some(3),
        "a pending newer snapshot is not installed until traffic arrives"
    );

    drop(data_path);
}

#[test]
fn late_snapshot_version_bookkeeping_cannot_rewrite_pending_or_newer_state() {
    let factory = FakeFactory::new();
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));
    assert_eq!(control.policy_snapshot().version, Some(1));

    let domains = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    control
        .replace_policy(replacement_policy(domains), Some(2))
        .expect("the swap publishes while the thread is blocked in recv");
    assert_eq!(
        control.policy_snapshot().version,
        Some(1),
        "the pending swap is not installed yet"
    );

    control.set_policy_snapshot_version(Some(99));
    assert_eq!(
        control.policy_snapshot().version,
        Some(1),
        "late bookkeeping must not rewrite a pending snapshot"
    );

    factory
        .source
        .push(generate::tcp_packet(443, 77, 0x18, b"wake"));
    wait_for_installed_version(&control, 2);

    control.set_policy_snapshot_version(Some(1));
    assert_eq!(
        control.policy_snapshot().version,
        Some(2),
        "bookkeeping after a swap must not regress the installed version"
    );

    drop(data_path);
}

#[test]
fn replace_policy_after_stop_is_refused() {
    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));

    data_path.stop();

    assert!(matches!(
        control.replace_policy(replacement_policy(DOMAINS), Some(2)),
        Err(DataPathError::Stopped)
    ));
    assert_eq!(control.policy_snapshot().version, Some(1));
}

#[test]
fn replace_policy_after_a_failed_close_is_close_failed() {
    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    data_path.stop();
    assert!(control.is_failed());

    assert!(matches!(
        control.replace_policy(replacement_policy(DOMAINS), Some(2)),
        Err(DataPathError::CloseFailed)
    ));

    factory.source.close();
    factory.log.wait_for("thread.exit");
    data_path.stop();
}

#[test]
fn replace_policy_during_a_failing_close_recovers_the_fatal_outcome() {
    use std::sync::mpsc;

    let mut factory = FakeFactory::new();
    factory.gate.hold();
    let close_gate = Arc::new(CloseGate::default());
    factory.close_gate = Some(Arc::clone(&close_gate));
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));

    let stopper = std::thread::spawn(move || data_path.stop());
    close_gate.wait_entered();
    assert!(control.is_stopping());
    assert!(!control.is_failed());

    let (tx, rx) = mpsc::channel();
    let waiter = control.clone();
    std::thread::spawn(move || {
        let result = waiter.replace_policy(replacement_policy(DOMAINS), Some(2));
        let _ = tx.send(result);
    });
    wait_for_policy_waiter(&control);

    close_gate.release();
    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the early-stopping waiter finishes");
    stopper.join().expect("stop thread joins");
    assert!(
        matches!(result, Err(DataPathError::CloseFailed)),
        "the fatal close must win over the early stopping flag, got {result:?}"
    );
    assert_eq!(control.policy_waiter_count(), 0, "the waiter has left");

    factory.gate.release();
    factory.log.wait_for("thread.exit");
}

#[test]
fn stop_while_a_swap_waits_reports_stopped() {
    use std::sync::mpsc;

    let factory = FakeFactory::new();
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));

    let (tx, rx) = mpsc::channel();
    let waiter = control.clone();
    std::thread::spawn(move || {
        let result = waiter.replace_policy(replacement_policy(DOMAINS), Some(2));
        let _ = tx.send(result);
    });
    wait_for_policy_waiter(&control);

    data_path.stop();

    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the swap waiter finishes");
    assert!(
        matches!(result, Err(DataPathError::Stopped)),
        "stop must release the swap waiter with Stopped, got {result:?}"
    );
    assert_eq!(control.policy_waiter_count(), 0, "the waiter has left");
}

#[test]
fn failed_close_while_a_swap_waits_reports_close_failed() {
    use std::sync::mpsc;

    let mut factory = FakeFactory::new();
    factory.close_outcome = CloseOutcome::Failed;
    let mut data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));

    let (tx, rx) = mpsc::channel();
    let waiter = control.clone();
    std::thread::spawn(move || {
        let result = waiter.replace_policy(replacement_policy(DOMAINS), Some(2));
        let _ = tx.send(result);
    });
    wait_for_policy_waiter(&control);

    data_path.stop();

    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the swap waiter finishes");
    assert!(
        matches!(result, Err(DataPathError::CloseFailed)),
        "a failed close must release the swap waiter with CloseFailed, got {result:?}"
    );
    assert_eq!(control.policy_waiter_count(), 0, "the waiter has left");

    factory.source.close();
    factory.log.wait_for("thread.exit");
    data_path.stop();
}

/// Rewrites the TCP source port and repairs both checksums.
fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    adpi_packet::fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet
}

fn counter(metrics: &LocalMetrics, name: &str) -> u64 {
    metrics.snapshot().counters.get(name).copied().unwrap_or(0)
}

fn wait_for_counter(metrics: &LocalMetrics, name: &str, value: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while counter(metrics, name) < value && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        counter(metrics, name) >= value,
        "timed out waiting for {name} >= {value}, got {}",
        counter(metrics, name)
    );
}

fn wait_for_sent(factory: &FakeFactory, packet: &PacketRecord) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if factory.sent().iter().any(|sent| sent.bytes == packet.bytes) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for the packet to be forwarded");
}

fn replacement_policy(domains: &str) -> RuntimePolicy {
    build_runtime_policy(&bundle(STRATEGIES, domains)).expect("replacement policy builds")
}

/// Returns the SYN that opens the flow and the ClientHello that classifies it.
fn tls_flow(host: &str, port: u16, seq: u32) -> (PacketRecord, PacketRecord) {
    let hello = with_source_port(generate::tls_client_hello(host, seq), port);
    let syn = with_source_port(
        generate::tcp_packet(443, seq.wrapping_sub(1), 0x02, b""),
        port,
    );
    (syn, hello)
}

#[test]
fn replace_policy_swap_is_consumed_by_new_flows() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let (discord_syn, discord_hello) = tls_flow("discord.com", 51_515, 1);
    factory.source.push(discord_syn);
    factory.source.push(discord_hello);
    wait_for_counter(&metrics, "pipeline.injected", 1);

    let replacement_domains = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let control = data_path.control();
    control
        .replace_policy(replacement_policy(replacement_domains), Some(2))
        .expect("policy swap publishes");

    // The packet thread was blocked in recv. This packet wakes it and must be
    // classified with the new policy, proving the swap is consumed by the real
    // pipeline rather than kept as a status-only copy.
    let (youtube_syn, youtube_hello) = tls_flow("youtube.com", 51_516, 2);
    factory.source.push(youtube_syn);
    factory.source.push(youtube_hello);
    wait_for_counter(&metrics, "pipeline.injected", 2);
    assert_eq!(
        control.policy_snapshot().version,
        Some(2),
        "status reports the snapshot the packet thread installed"
    );

    let before = counter(&metrics, "pipeline.injected");
    let (discord_syn, discord_hello) = tls_flow("discord.com", 51_517, 7);
    factory.source.push(discord_syn);
    factory.source.push(discord_hello.clone());
    wait_for_sent(&factory, &discord_hello);
    assert_eq!(
        counter(&metrics, "pipeline.injected"),
        before,
        "discord is no longer allowlisted and must stay direct"
    );

    drop(data_path);
}

#[test]
fn invalid_replacement_policy_is_refused_before_it_can_change_state() {
    let factory = FakeFactory::new();
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();
    control.set_policy_snapshot_version(Some(1));
    let before = control.policy_snapshot();

    let broken = build_runtime_policy(&bundle(
        r#"version = 1

[[strategies]]
id = "tls_disorder"
enabled = true
risk = "low"
cost = 10
"#,
        DOMAINS,
    ))
    .expect_err("an unknown strategy must not build");
    assert!(matches!(broken, DataPathError::Policy(_)));
    assert_eq!(
        control.policy_snapshot(),
        before,
        "a rejected candidate must not touch the active snapshot"
    );

    drop(data_path);
}

#[test]
fn policy_snapshot_never_mixes_version_and_skipped_rules() {
    let factory = FakeFactory::new();
    let data_path = start_with_factory(&factory, config(), LocalMetrics::new()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    let skipped_domains = r#"version = 1

[[rules]]
pattern = "api.example.com"
action = "allow"
strategy_candidates = ["tls_split"]
exclusions = ["api.example.com"]
"#;
    let skipped_policy = replacement_policy(skipped_domains);
    let skipped_count = skipped_policy.skipped_rules.len();
    assert!(skipped_count > 0);

    let reader = {
        let control = control.clone();
        std::thread::spawn(move || {
            for _ in 0..200 {
                let snapshot = control.policy_snapshot();
                if snapshot.version == Some(2) {
                    assert_eq!(
                        snapshot.skipped_rules.len(),
                        skipped_count,
                        "version 2 must always carry its own skipped rules"
                    );
                } else {
                    assert_eq!(
                        snapshot.skipped_rules.len(),
                        0,
                        "the initial snapshot has no skipped rules"
                    );
                }
            }
        })
    };

    control
        .replace_policy(skipped_policy, Some(2))
        .expect("swap publishes");
    // Wake the packet thread so it installs the new snapshot.
    factory.source.push(with_source_port(
        generate::tcp_packet(443, 9, 0x18, b"wake"),
        51_518,
    ));
    reader.join().expect("snapshot reader joins");

    drop(data_path);
}

/// SYN + one HTTP request head without a Host header on the documentation
/// server address.
///
/// The request is splittable but carries no domain, so classification can only
/// come from a DNS observation: exactly the IP-only flow Task 10 wires.
fn ip_only_flow(port: u16, seq: u32) -> (PacketRecord, PacketRecord) {
    let syn = with_source_port(generate::tcp_packet(80, seq, 0x02, b""), port);
    let data = with_source_port(
        generate::tcp_packet(80, seq.wrapping_add(1), 0x18, b"GET / HTTP/1.1\r\n\r\n"),
        port,
    );
    (syn, data)
}

#[test]
fn a_dns_observation_classifies_an_ip_only_flow() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    let data_path = start_with_factory(&factory, ip_only_config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    assert!(
        control.observe_dns(
            IpAddr::V4(generate::SERVER_IP.into()),
            DomainName::parse("discord.com").expect("valid domain"),
            Duration::from_secs(60),
        ),
        "a fresh observation must be accepted"
    );
    assert_eq!(control.dns_observation_count(), 1);

    let (syn, data) = ip_only_flow(51_700, 1);
    factory.source.push(syn);
    factory.source.push(data);

    wait_for_counter(&metrics, "pipeline.injected", 1);
    drop(data_path);
}

#[test]
fn a_dns_observation_never_overrides_an_ip_literal_host() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    // `ip_only_config` enables http_host_split for discord.com, so a resolver
    // fallback that overrode the IP-literal Host would inject here. The sibling
    // test proves the same config and observation do inject for a domain-only
    // request, so this is a discriminating negative case, not an inert one.
    let data_path = start_with_factory(&factory, ip_only_config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    assert!(control.observe_dns(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse("discord.com").expect("valid domain"),
        Duration::from_secs(60),
    ));

    let payload = generate::http_request_payload("198.51.100.20");
    let syn = with_source_port(generate::tcp_packet(80, 1_000, 0x02, b""), 51_701);
    let data = with_source_port(generate::tcp_packet(80, 1_001, 0x18, &payload), 51_701);
    factory.source.push(syn);
    factory.source.push(data.clone());

    wait_for_sent(&factory, &data);
    assert_eq!(
        counter(&metrics, "pipeline.injected"),
        0,
        "the IP-literal Host rule must win over the DNS observation"
    );
    let sent = factory.sent();
    assert!(
        sent.iter().any(|packet| packet.bytes == data.bytes),
        "the IP-literal flow must stay byte-identical direct"
    );
    drop(data_path);
}

#[test]
fn a_dns_observation_never_overrides_an_ip_literal_sni() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    // `config` enables tls_split for discord.com, so a resolver fallback that
    // replaced the IP-literal SNI would inject the real ClientHello.
    let data_path = start_with_factory(&factory, config(), metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");
    let control = data_path.control();

    assert!(control.observe_dns(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse("discord.com").expect("valid domain"),
        Duration::from_secs(60),
    ));

    let hello = with_source_port(generate::tls_client_hello("198.51.100.20", 2_000), 51_702);
    let syn = with_source_port(generate::tcp_packet(443, 1_999, 0x02, b""), 51_702);
    factory.source.push(syn);
    factory.source.push(hello.clone());

    wait_for_sent(&factory, &hello);
    assert_eq!(
        counter(&metrics, "pipeline.injected"),
        0,
        "the IP-literal SNI rule must win over the DNS observation"
    );
    let sent = factory.sent();
    assert!(
        sent.iter().any(|packet| packet.bytes == hello.bytes),
        "the IP-literal SNI flow must stay byte-identical direct"
    );
    drop(data_path);
}

#[test]
fn semantic_split_positions_and_fake_modifiers_map_into_runtime_profiles() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["midsld", "endhost"]

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
fake_host = "cover.example"
ttl = 4
repeats = 2
split_positions = ["sni"]
rndsni = ["a.example", "b.example"]
rnd = true
dupsid = true
tcp_md5 = true
tcp_ts_up = true
ack_offset = -7
"#;
    const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split", "tls_fake_sni"]
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");

    let split_id = adpi_model::StrategyId::new("tls_split");
    let split = policy
        .pipeline
        .strategy(&split_id)
        .expect("tls_split is built");
    match &split.profile {
        adpi_strategies::StrategyProfile::TlsRecordSplit(profile) => {
            assert_eq!(
                profile.positions(),
                &[
                    adpi_strategies::TlsSplitPosition::END_HOST,
                    adpi_strategies::TlsSplitPosition::MID_SLD,
                ],
                "semantic positions reach the profile in a deterministic order"
            );
            assert_eq!(profile.split_at(), 0);
        }
        other => panic!("unexpected profile: {other:?}"),
    }

    let fake_id = adpi_model::StrategyId::new("tls_fake_sni");
    let fake = policy
        .pipeline
        .strategy(&fake_id)
        .expect("tls_fake_sni is built");
    match &fake.profile {
        adpi_strategies::StrategyProfile::FakeTls(profile) => {
            assert_eq!(profile.ttl(), 4);
            assert_eq!(profile.repeats(), 2);
            assert_eq!(profile.split_at(), 0);
            assert_eq!(
                profile.split_positions(),
                &[adpi_strategies::TlsSplitPosition::SNI]
            );
            assert!(profile.rnd());
            assert!(profile.dupsid());
            assert!(profile.tcp_md5());
            assert!(profile.tcp_ts_up());
            assert_eq!(profile.ack_offset(), -7);
            assert_eq!(
                profile
                    .rndsni()
                    .iter()
                    .map(adpi_model::DomainName::as_str)
                    .collect::<Vec<_>>(),
                vec!["a.example", "b.example"]
            );
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn disorder_and_seqovl_map_into_runtime_profiles() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 16
disorder = true
seqovl = 8

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
fake_host = "cover.example"
ttl = 3
repeats = 2
split_positions = ["sni"]
disorder = true
seqovl = 4
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");

    let split = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_split"))
        .expect("tls_split is built");
    match &split.profile {
        adpi_strategies::StrategyProfile::TlsRecordSplit(profile) => {
            assert_eq!(profile.split_at(), 16);
            assert!(profile.disorder());
            assert_eq!(profile.seqovl(), 8);
        }
        other => panic!("unexpected profile: {other:?}"),
    }

    let fake = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_fake_sni"))
        .expect("tls_fake_sni is built");
    match &fake.profile {
        adpi_strategies::StrategyProfile::FakeTls(profile) => {
            assert_eq!(
                profile.split_positions(),
                &[adpi_strategies::TlsSplitPosition::SNI]
            );
            assert!(profile.disorder());
            assert_eq!(profile.seqovl(), 4);
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn shipped_config_uses_fake_sni_first_for_the_blocked_sites() {
    const YOUTUBE: [&str; 10] = [
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "i.ytimg.com",
        "*.googlevideo.com",
        "yt3.ggpht.com",
        "yt3.googleusercontent.com",
        "*.youtube.com",
        "*.ytimg.com",
        "*.ggpht.com",
    ];
    // X and Discord are reset by this ISP even with a disordered split: a
    // reassembling filter still finds the real SNI in one of the segments.
    // The fake ClientHello is the only live-tested evader on those hosts.
    const FAKE_X_DISCORD: [&str; 9] = [
        "x.com",
        "www.x.com",
        "api.x.com",
        "pbs.twimg.com",
        "t.co",
        "discord.com",
        "gateway.discord.gg",
        "cdn.discordapp.com",
        "media.discordapp.net",
    ];

    // Subdomain rules added after the live run; the one exact host is listed
    // with the wildcards because it must keep the same fake-first profile.
    const FAKE_SUBDOMAINS: [&str; 8] = [
        "*.x.com",
        "*.twimg.com",
        "*.discord.com",
        "remote-auth-gateway.discord.gg",
        "*.discord.gg",
        "*.discordapp.com",
        "*.discordapp.net",
        "*.discord.media",
    ];

    const FAKE_ROBLOX: [&str; 6] = [
        "roblox.com",
        "*.roblox.com",
        "*.rbxcdn.com",
        "rbx.com",
        "*.rbx.com",
        "roblox-api.arkoselabs.com",
    ];

    let config_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let bundle = ConfigBundle::load(&config_dir).expect("the shipped config loads");
    validate_bundle(&bundle).expect("the shipped config validates");

    for (id, expected_disorder) in [("tls_split", false), ("tls_multidisorder", true)] {
        let strategy = bundle
            .strategies
            .iter()
            .find(|strategy| strategy.id.as_str() == id)
            .unwrap_or_else(|| panic!("config/strategies.toml must declare {id}"));
        let disorder = strategy
            .parameters
            .get("disorder")
            .and_then(|value| value.as_bool());
        assert_eq!(
            disorder,
            Some(expected_disorder),
            "config/strategies.toml: {id}.disorder must be {expected_disorder}"
        );
        let positions: Vec<&str> = strategy
            .parameters
            .get("split_positions")
            .and_then(|value| value.as_array())
            .map(|values| values.iter().filter_map(|value| value.as_str()).collect())
            .unwrap_or_default();
        assert_eq!(
            positions,
            ["sni", "midsld"],
            "config/strategies.toml: {id}.split_positions must be [sni, midsld]"
        );
    }

    for pattern in YOUTUBE {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            [
                "tls_multidisorder",
                "tls_fake_sni",
                "tls_fake_autottl",
                "tls_fake_badsum",
                "tls_fake_md5",
            ],
            "config/domains.toml: {pattern} must start with tls_multidisorder, got {candidates:?}"
        );
    }

    for pattern in FAKE_X_DISCORD {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            [
                "tls_fake_sni",
                "tls_multidisorder",
                "tls_fake_autottl",
                "tls_fake_badsum",
                "tls_fake_md5",
            ],
            "config/domains.toml: {pattern} must start with tls_fake_sni, got {candidates:?}"
        );
    }

    for pattern in FAKE_SUBDOMAINS.iter().chain(FAKE_ROBLOX.iter()).copied() {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            ["tls_fake_sni", "tls_multidisorder"],
            "config/domains.toml: {pattern} must keep tls_fake_sni first, got {candidates:?}"
        );
    }

    // GitHub is not filtered; keep it on the ordered split so the shipped
    // allowlist stays explicit about what does not need a faked profile.
    for pattern in ["github.com", "objects.githubusercontent.com"] {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            ["tls_split", "http_host_split"],
            "config/domains.toml: {pattern} must stay on the ordered split, got {candidates:?}"
        );
    }

    // YouTube service nodes keep the ordered split first: a disordered burst
    // to generate_204 was reset by the ISP and stalled SABR playback.
    let pattern = "*.c.youtube.com";
    let rule = bundle
        .domains
        .iter()
        .find(|rule| rule.pattern == pattern)
        .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
    let candidates: Vec<&str> = rule
        .strategy_candidates
        .iter()
        .map(|id| id.as_str())
        .collect();
    assert_eq!(
        candidates.as_slice(),
        [
            "tls_split",
            "tls_multidisorder",
            "tls_fake_autottl",
            "tls_fake_badsum",
            "tls_fake_md5",
        ],
        "config/domains.toml: {pattern} must try the ordered split first"
    );

    // Compact T1.4 additions keep the exact same strategy priorities.
    const COMPACT_YOUTUBE: [&str; 7] = [
        "youtu.be",
        "gvt1.com",
        "*.gvt1.com",
        "gstatic.com",
        "*.gstatic.com",
        "youtube-nocookie.com",
        "*.youtube-nocookie.com",
    ];
    const COMPACT_FAKE_FIRST: [&str; 20] = [
        "dis.gd",
        "discordstatus.com",
        "*.discordstatus.com",
        "discordactivities.com",
        "*.discordactivities.com",
        "betterttv.net",
        "*.betterttv.net",
        "frankerfacez.com",
        "*.frankerfacez.com",
        "cloudflare-ech.com",
        "*.cloudflare-ech.com",
        "encryptedsni.com",
        "*.encryptedsni.com",
        "rblx.com",
        "*.rblx.com",
        "*.rbxinfra.net",
        "roblox.net",
        "*.roblox.net",
        "roblox.org",
        "*.roblox.org",
    ];
    const RU_EXCLUDES: [&str; 40] = [
        "gosuslugi.ru",
        "*.gosuslugi.ru",
        "nalog.gov.ru",
        "*.nalog.gov.ru",
        "mos.ru",
        "*.mos.ru",
        "sberbank.ru",
        "*.sberbank.ru",
        "tbank.ru",
        "*.tbank.ru",
        "tinkoff.ru",
        "*.tinkoff.ru",
        "vtb.ru",
        "*.vtb.ru",
        "alfabank.ru",
        "*.alfabank.ru",
        "gazprombank.ru",
        "*.gazprombank.ru",
        "raiffeisen.ru",
        "*.raiffeisen.ru",
        "yandex.ru",
        "*.yandex.ru",
        "ya.ru",
        "*.ya.ru",
        "vk.com",
        "*.vk.com",
        "vk.ru",
        "*.vk.ru",
        "ozon.ru",
        "*.ozon.ru",
        "wildberries.ru",
        "*.wildberries.ru",
        "wb.ru",
        "*.wb.ru",
        "steampowered.com",
        "*.steampowered.com",
        "steamcommunity.com",
        "*.steamcommunity.com",
        "steamstatic.com",
        "*.steamstatic.com",
    ];

    for pattern in COMPACT_YOUTUBE {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            ["tls_multidisorder", "tls_fake_sni"],
            "config/domains.toml: {pattern} must start with tls_multidisorder, got {candidates:?}"
        );
    }

    for pattern in COMPACT_FAKE_FIRST {
        let rule = bundle
            .domains
            .iter()
            .find(|rule| rule.pattern == pattern)
            .unwrap_or_else(|| panic!("config/domains.toml must declare the rule {pattern}"));
        let candidates: Vec<&str> = rule
            .strategy_candidates
            .iter()
            .map(|id| id.as_str())
            .collect();
        assert_eq!(
            candidates.as_slice(),
            ["tls_fake_sni", "tls_multidisorder"],
            "config/domains.toml: {pattern} must start with tls_fake_sni, got {candidates:?}"
        );
    }

    // The disordered profile must not leak onto an unrelated rule; it stays a
    // fallback for the fake-first sites, so they count as allowed carriers.
    let disorder_patterns: Vec<&str> = YOUTUBE
        .iter()
        .chain(COMPACT_YOUTUBE.iter())
        .chain(FAKE_X_DISCORD.iter())
        .chain(FAKE_SUBDOMAINS.iter())
        .chain(FAKE_ROBLOX.iter())
        .chain(COMPACT_FAKE_FIRST.iter())
        .chain(["*.c.youtube.com"].iter())
        .copied()
        .collect();
    for rule in &bundle.domains {
        if rule
            .strategy_candidates
            .iter()
            .any(|id| id.as_str() == "tls_multidisorder")
        {
            assert!(
                disorder_patterns.contains(&rule.pattern.as_str()),
                "config/domains.toml: {} carries tls_multidisorder but is not a blocked-site rule",
                rule.pattern
            );
        }
    }

    // Basic RU services must stay explicit excludes; all other pinned rules
    // must remain allow rules with no stray per-rule exclusions.
    let mut allow_count = 0usize;
    let mut exclude_count = 0usize;
    for rule in &bundle.domains {
        if RU_EXCLUDES.contains(&rule.pattern.as_str()) {
            assert_eq!(
                rule.action,
                RuleAction::Exclude,
                "config/domains.toml: {} must stay an exclude rule",
                rule.pattern
            );
            assert!(
                rule.strategy_candidates.is_empty(),
                "config/domains.toml: exclude rule {} must not carry strategy_candidates, got {:?}",
                rule.pattern,
                rule.strategy_candidates
            );
            exclude_count += 1;
        } else {
            assert_eq!(
                rule.action,
                RuleAction::Allow,
                "config/domains.toml: {} must stay an allow rule",
                rule.pattern
            );
            assert!(
                rule.exclusions.is_empty(),
                "config/domains.toml: {} must not exclude anything, got {:?}",
                rule.pattern,
                rule.exclusions
            );
            allow_count += 1;
        }
    }

    assert_eq!(
        allow_count, 63,
        "config/domains.toml must keep 63 allow rules (36 original + 27 compact additions), got {allow_count}"
    );
    assert_eq!(
        exclude_count, 40,
        "config/domains.toml must keep 40 basic RU exclude rules, got {exclude_count}"
    );

    // The rule list itself is part of the contract: a new pattern must be
    // added here together with its expected action and profile.
    assert_eq!(
        bundle.domains.len(),
        allow_count + exclude_count,
        "config/domains.toml must keep exactly the pinned set of rules, got {}",
        bundle.domains.len()
    );

    // Every pattern must be declared once: a duplicate silently replaces the
    // earlier rule in file order for wildcard apexes.
    let mut seen: Vec<&str> = Vec::new();
    for rule in &bundle.domains {
        assert!(
            !seen.contains(&rule.pattern.as_str()),
            "config/domains.toml: duplicate rule pattern {}",
            rule.pattern
        );
        seen.push(rule.pattern.as_str());
    }
}

#[test]
fn tls_multidisorder_maps_into_the_split_profile_with_disorder() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = false

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");

    for (id, expected_disorder) in [("tls_split", false), ("tls_multidisorder", true)] {
        let strategy = policy
            .pipeline
            .strategy(&adpi_model::StrategyId::new(id))
            .unwrap_or_else(|| panic!("{id} is built"));
        match &strategy.profile {
            adpi_strategies::StrategyProfile::TlsRecordSplit(profile) => {
                assert_eq!(
                    profile.positions(),
                    &[
                        adpi_strategies::TlsSplitPosition::MID_SLD,
                        adpi_strategies::TlsSplitPosition::SNI,
                    ],
                    "{id} keeps the same semantic split positions"
                );
                assert_eq!(
                    profile.disorder(),
                    expected_disorder,
                    "{id} must carry disorder from its own parameters"
                );
            }
            other => panic!("unexpected profile for {id}: {other:?}"),
        }
    }
}

#[test]
fn randomize_split_maps_into_the_split_profile() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
randomize_split = true
"#;
    const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");
    let strategy = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_split"))
        .expect("tls_split is built");
    match &strategy.profile {
        adpi_strategies::StrategyProfile::TlsRecordSplit(profile) => {
            assert!(
                profile.randomize(),
                "randomize_split must reach the profile"
            );
            assert_eq!(
                profile.positions(),
                &[
                    adpi_strategies::TlsSplitPosition::MID_SLD,
                    adpi_strategies::TlsSplitPosition::SNI,
                ]
            );
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn randomize_split_fails_closed_without_an_sni_anchor() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
randomize_split = true
"#;
    const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_split"]
"#;
    let bundle = bundle(STRATEGIES, DOMAINS);
    let error = build_runtime_policy(&bundle).expect_err("the builder must fail closed");
    assert!(
        format!("{error}").contains("sni"),
        "the error must explain the missing sni anchor: {error}"
    );
}

#[test]
fn youtube_rules_release_disordered_segments_while_x_stays_ordered() {
    use adpi_core::selection::SelectorController;

    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = false

[[strategies]]
id = "tls_multidisorder"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_positions = ["sni", "midsld"]
disorder = true

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
fake_host = "cover.example"
ttl = 3
"#;
    const DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["tls_multidisorder", "tls_fake_sni"]

[[rules]]
pattern = "x.com"
action = "allow"
strategy_candidates = ["tls_split", "tls_fake_sni"]
"#;

    // Runs the shipped selection path for one TLS flow and returns the TCP
    // sequence numbers of the released ClientHello segments in delivery order.
    fn released_sequences(host: &str, port: u16) -> Vec<u32> {
        let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");
        let rules = policy.rule_candidates();
        let selection = policy.selection;
        let (syn, hello) = tls_flow(host, port, 1);
        let mut pipeline = Pipeline::new(
            policy.pipeline,
            FakePacketSource::new([syn, hello]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        )
        .with_controller(SelectorController::with_rules(selection, rules));

        assert!(
            matches!(
                pipeline.run_next().expect("SYN is processed"),
                PipelineStep::Forwarded(_)
            ),
            "the SYN opens the flow"
        );
        assert!(
            matches!(
                pipeline.run_next().expect("ClientHello is processed"),
                PipelineStep::Injected(_)
            ),
            "{host} must be transformed by its first candidate"
        );
        pipeline
            .sink()
            .sent()
            .iter()
            .skip(1)
            .map(|packet| {
                PacketView::parse(&packet.bytes, &packet.addr)
                    .expect("released segment parses")
                    .tcp()
                    .expect("released segment has TCP")
                    .header
                    .seq
            })
            .collect()
    }

    let youtube = released_sequences("youtube.com", 51_515);
    assert!(
        youtube.len() > 1,
        "the semantic split releases several segments: {youtube:?}"
    );
    assert!(
        youtube.windows(2).all(|pair| pair[0] > pair[1]),
        "tls_multidisorder must release segments in reverse sequence order: {youtube:?}"
    );

    let x = released_sequences("x.com", 51_516);
    assert!(
        x.len() > 1,
        "the ordered split still releases several segments: {x:?}"
    );
    assert!(
        x.windows(2).all(|pair| pair[0] < pair[1]),
        "tls_split must release segments in ascending sequence order: {x:?}"
    );
}

#[test]
fn explicit_fake_sni_maps_into_the_profile() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
sni = "cover.example"
ttl = 3
"#;
    let policy = build_runtime_policy(&bundle(STRATEGIES, DOMAINS)).expect("policy builds");
    let fake = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_fake_sni"))
        .expect("tls_fake_sni is built");
    match &fake.profile {
        adpi_strategies::StrategyProfile::FakeTls(profile) => {
            assert_eq!(profile.sni().as_str(), "cover.example");
            assert_eq!(profile.split_at(), 0);
            assert!(profile.split_positions().is_empty());
        }
        other => panic!("unexpected profile: {other:?}"),
    }
}

#[test]
fn both_split_forms_are_a_clear_policy_error_even_without_validation() {
    const STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
split_positions = ["sni"]
"#;
    let error = build_runtime_policy(&bundle(STRATEGIES, DOMAINS))
        .expect_err("both split forms must not build");
    let DataPathError::Policy(message) = error else {
        panic!("expected a policy error");
    };
    assert!(
        message.contains("split_offset") && message.contains("split_positions"),
        "the error must name both forms: {message}"
    );
}

#[test]
fn unvalidated_fake_and_split_parameters_fail_closed_in_the_builder() {
    const FAKE_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_fake_sni"]
"#;
    let nine_domains = (0..9)
        .map(|index| format!("\"host-{index}.example\""))
        .collect::<Vec<_>>()
        .join(", ");
    let cases = [
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nrndsni = []\n".to_owned(),
            FAKE_DOMAINS,
            "rndsni",
        ),
        (
            "tls_fake_sni",
            format!("fake_host = \"example.org\"\nttl = 3\nrndsni = [{nine_domains}]\n"),
            FAKE_DOMAINS,
            "rndsni",
        ),
        (
            "tls_split",
            "split_positions = [\"sni\", \"sni\"]\n".to_owned(),
            DOMAINS,
            "split_positions",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nsplit_offset = 0\n".to_owned(),
            FAKE_DOMAINS,
            "split_offset",
        ),
        (
            "tls_fake_sni",
            "fake_host = \"example.org\"\nttl = 3\nseqovl = 1\n".to_owned(),
            FAKE_DOMAINS,
            "seqovl",
        ),
        (
            "tls_split",
            "seqovl = 4\n".to_owned(),
            DOMAINS,
            "split_offset",
        ),
    ];

    for (id, parameters, domains, field) in cases {
        let strategies = format!(
            "version = 1\n\n[[strategies]]\nid = \"{id}\"\nenabled = true\nrisk = \"medium\"\ncost = 20\n\n[strategies.parameters]\n{parameters}"
        );
        let bundle = ConfigBundle::from_toml_strs("version = 1\n", domains, &strategies)
            .expect("the unvalidated fixture still parses");
        assert!(
            validate_bundle(&bundle).is_err(),
            "{id} with {field} must fail validation"
        );
        let error = build_runtime_policy(&bundle)
            .expect_err("the builder must mirror validation instead of normalizing");
        let DataPathError::Policy(message) = error else {
            panic!("expected a policy error for {field}");
        };
        assert!(
            message.contains(field),
            "the builder error must name {field}: {message}"
        );
    }
}

#[test]
fn an_ip_shaped_domain_and_cidr_rule_keep_separate_state() {
    let factory = FakeFactory::new();
    let metrics = LocalMetrics::new();
    // The exact rule matches a client-controlled SNI that looks like the IPv4
    // display label. The CIDR rule must decide only the no-SNI flow, and both
    // states must stay independent.
    const BOTH_STRATEGIES: &str = r#"version = 1

[[strategies]]
id = "tls_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1

[[strategies]]
id = "http_host_split"
enabled = true
risk = "low"
cost = 10

[strategies.parameters]
split_offset = 1
"#;
    let domains = r#"version = 1

[[rules]]
pattern = "ip-198.51.100.20"
action = "allow"
strategy_candidates = ["tls_split"]

[[rules]]
pattern = "198.51.100.0/24"
action = "allow"
strategy_candidates = ["http_host_split"]
"#;
    let mut data_path_config = config();
    data_path_config.config = bundle(BOTH_STRATEGIES, domains);
    let data_path = start_with_factory(&factory, data_path_config, metrics.clone()).expect("start");
    factory.log.wait_for("pipeline.recv");

    let (syn, hello) = tls_flow("ip-198.51.100.20", 51_730, 10);
    factory.source.push(syn);
    factory.source.push(hello);
    wait_for_counter(&metrics, "pipeline.injected", 1);

    let (syn, data) = ip_only_flow(51_731, 20);
    factory.source.push(syn);
    factory.source.push(data);
    wait_for_counter(&metrics, "pipeline.injected", 2);

    let status = data_path.control().selection_status();
    let rows: Vec<_> = status
        .domains
        .iter()
        .filter(|row| row.domain.as_str() == "ip-198.51.100.20")
        .collect();
    assert_eq!(
        rows.len(),
        2,
        "a same-named domain and IPv4 rule must keep two states: {:?}",
        status
            .domains
            .iter()
            .map(|row| (
                row.domain.as_str(),
                row.ipv4,
                row.active_strategy.as_ref().map(|s| s.as_str())
            ))
            .collect::<Vec<_>>()
    );
    let strategies: Vec<&str> = rows
        .iter()
        .filter_map(|row| row.active_strategy.as_ref().map(|s| s.as_str()))
        .collect();
    assert!(strategies.contains(&"tls_split"));
    assert!(strategies.contains(&"http_host_split"));
    assert!(rows.iter().any(|row| row.ipv4.is_none()));
    assert!(rows
        .iter()
        .any(|row| row.ipv4 == Some("198.51.100.20".parse().expect("IPv4"))));

    drop(data_path);
}

const COMPOSITE_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["composite_shipped"]
"#;

fn composite_strategy_doc(steps: &str) -> String {
    format!(
        "version = 1\n\n[[strategies]]\nid = \"composite_shipped\"\nenabled = true\nrisk = \"medium\"\ncost = 20\n\n{steps}"
    )
}

#[test]
fn composite_steps_build_the_same_plan_as_the_flat_fake_and_split() {
    const FLAT: &str = r#"version = 1

[[strategies]]
id = "tls_fake_sni"
enabled = true
risk = "medium"
cost = 20

[strategies.parameters]
fake_host = "www.google.com"
ttl = 8
repeats = 6
seq_offset = 1000
split_offset = 1
"#;
    const FLAT_DOMAINS: &str = r#"version = 1

[[rules]]
pattern = "discord.com"
action = "allow"
strategy_candidates = ["tls_fake_sni"]
"#;
    let flat_policy = build_runtime_policy(&bundle(FLAT, FLAT_DOMAINS)).expect("flat policy");
    let flat = flat_policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("tls_fake_sni"))
        .expect("flat strategy");

    let steps = r#"[[strategies.steps]]
kind = "fake"
fake_host = "www.google.com"
ttl = 8
repeats = 6
seq_offset = 1000

[[strategies.steps]]
kind = "split"
split_offset = 1"#;
    let doc = composite_strategy_doc(steps);
    let composite_policy =
        build_runtime_policy(&bundle(&doc, COMPOSITE_DOMAINS)).expect("composite policy");
    let composite = composite_policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("composite_shipped"))
        .expect("composite strategy");

    match &composite.profile {
        adpi_strategies::StrategyProfile::Composite(profile) => {
            assert_eq!(profile.fake().map(|fake| fake.ttl()), Some(8));
            assert_eq!(profile.split().map(|split| split.split_at()), Some(1));
        }
        other => panic!("unexpected profile: {other:?}"),
    }
    assert_eq!(composite.chain(), vec!["fake", "split"]);

    let packet = generate::tls_client_hello("discord.com", 2_000);
    let expected = flat.apply_bytes(&packet.bytes, &packet.addr);
    let actual = composite.apply_bytes(&packet.bytes, &packet.addr);
    assert_eq!(actual, expected);
    assert_eq!(actual.fake_packets.len(), 6);
    assert_eq!(actual.outputs.len(), 2);
}

#[test]
fn composite_step_shape_and_parameter_errors_fail_validation_and_the_builder() {
    let cases = [
        ("steps = []", "empty steps list"),
        (
            "[[strategies.steps]]\nkind = \"teleport\"\n",
            "unknown step kind",
        ),
        (
            "[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"a.example\"\nttl = 3\n\n[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"b.example\"\nttl = 3\n",
            "repeats a step kind",
        ),
        (
            "[strategies.parameters]\nsplit_offset = 1\n\n[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"a.example\"\nttl = 3\n",
            "mixes typed steps",
        ),
        (
            "[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"a.example\"\nttl = 3\nsplit_offset = 1\n",
            "not supported by a fake step",
        ),
        (
            "[[strategies.steps]]\nkind = \"split\"\nsplit_offset = 1\nfake_host = \"a.example\"\n",
            "not supported by a split step",
        ),
        (
            "[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"a.example\"\nttl = 3\nbogus = 1\n",
            "bogus",
        ),
    ];

    for (steps, expected) in cases {
        let doc = composite_strategy_doc(steps);
        let bundle = bundle(&doc, COMPOSITE_DOMAINS);
        assert!(
            validate_bundle(&bundle).is_err(),
            "validation must reject: {steps}"
        );
        let error = build_runtime_policy(&bundle).expect_err("the builder must reject the same");
        let DataPathError::Policy(message) = error else {
            panic!("expected a policy error for {steps}");
        };
        assert!(
            message.contains(expected),
            "builder error must mention {expected:?}: {message}"
        );
    }
}

#[test]
fn split_only_and_fake_only_composites_build() {
    let packet = generate::tls_client_hello("discord.com", 2_000);

    let fake_only = composite_strategy_doc(
        "[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"www.google.com\"\nttl = 3\n",
    );
    let policy = build_runtime_policy(&bundle(&fake_only, COMPOSITE_DOMAINS)).expect("fake only");
    let strategy = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("composite_shipped"))
        .expect("fake-only composite");
    let plan = strategy.apply_bytes(&packet.bytes, &packet.addr);
    assert_eq!(strategy.chain(), vec!["fake"]);
    assert_eq!(plan.fake_packets.len(), 1);
    assert_eq!(plan.outputs.len(), 1);

    let split_only =
        composite_strategy_doc("[[strategies.steps]]\nkind = \"split\"\nsplit_offset = 1\n");
    let policy = build_runtime_policy(&bundle(&split_only, COMPOSITE_DOMAINS)).expect("split only");
    let strategy = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("composite_shipped"))
        .expect("split-only composite");
    let plan = strategy.apply_bytes(&packet.bytes, &packet.addr);
    assert_eq!(strategy.chain(), vec!["split"]);
    assert!(plan.fake_packets.is_empty());
    assert_eq!(plan.outputs.len(), 2);
}

#[test]
fn policy_forwards_quic_action_udplen_and_ipfrag_profiles() {
    let udplen_doc = composite_strategy_doc(
        "[[strategies.steps]]\nkind = \"udplen\"\nincrement = 8\nmax_mtu = 1400\n",
    );
    let policy = build_runtime_policy(&bundle(&udplen_doc, COMPOSITE_DOMAINS)).expect("udplen");
    let strategy = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("composite_shipped"))
        .expect("udplen strategy");
    assert_eq!(strategy.chain(), vec!["udplen"]);

    let ipfrag_doc = composite_strategy_doc(
        "[[strategies.steps]]\nkind = \"ipfrag\"\npos_tcp = 32\npos_udp = 8\ndisorder = true\n",
    );
    let policy = build_runtime_policy(&bundle(&ipfrag_doc, COMPOSITE_DOMAINS)).expect("ipfrag");
    let strategy = policy
        .pipeline
        .strategy(&adpi_model::StrategyId::new("composite_shipped"))
        .expect("ipfrag strategy");
    assert_eq!(strategy.chain(), vec!["ipfrag"]);

    let domains_with_quic_action = r#"
version = 1

[[rules]]
pattern = "youtube.com"
action = "allow"
strategy_candidates = ["composite_shipped"]
quic_action = "drop"

[[rules]]
pattern = "*.googlevideo.com"
action = "allow"
strategy_candidates = ["composite_shipped"]
quic_action = "icmp_unreachable"
"#;
    let mut cfg = bundle(&ipfrag_doc, domains_with_quic_action);
    cfg.service.filter.udp = true;
    cfg.service.voice.enabled = true;
    cfg.service.voice.udplen_increment = Some(12);
    cfg.service.voice.fake = Some(adpi_config::VoiceFakeConfig::default());

    let policy = build_runtime_policy(&cfg).expect("policy with quic_action and udplen_increment");
    let quic = policy.pipeline.quic.expect("quic policy");
    assert_eq!(quic.udplen_increment, Some(12));
    assert_eq!(
        quic.allowlist
            .quic_action_for(&adpi_model::DomainName::parse("youtube.com").unwrap()),
        Some(adpi_core::QuicAction::Drop)
    );
    assert_eq!(
        quic.allowlist
            .quic_action_for(&adpi_model::DomainName::parse("rr1.googlevideo.com").unwrap()),
        Some(adpi_core::QuicAction::IcmpUnreachable)
    );
}
