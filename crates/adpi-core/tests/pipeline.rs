//! Integration-тесты сквозного fail-open packet pipeline.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineError, PipelineStep, SinkDelivery, METRIC_CLOCK_ERRORS,
    METRIC_DIRECT, METRIC_FAIL_OPEN, METRIC_FAIL_OPEN_FAILED, METRIC_FAIL_OPEN_POLICY_KEY_MISMATCH,
    METRIC_FAIL_OPEN_POLICY_PANIC, METRIC_FAIL_OPEN_REASSEMBLED, METRIC_FAIL_OPEN_SEGMENTATION,
    METRIC_FAIL_OPEN_SINK, METRIC_FAIL_OPEN_TRANSFORM, METRIC_FAST_DIRECT, METRIC_FLOW_OVERFLOW,
    METRIC_FLOW_REUSE, METRIC_HANDSHAKE_OVERFLOW, METRIC_INJECTED, METRIC_REASSEMBLY_ABANDONED,
    METRIC_REASSEMBLY_FLUSHED, METRIC_REASSEMBLY_HELD, METRIC_REASSEMBLY_RELEASED,
    METRIC_REASSEMBLY_TAIL_BYTES, METRIC_SINK_ERRORS, METRIC_SINK_PANICS, METRIC_STICKY_DIRECT,
    METRIC_TIME_BUDGET_EXCEEDED, METRIC_UNKNOWN_STRATEGY, REASON_POLICY_KEY_MISMATCH,
    REASON_POLICY_PANIC, REASON_STRATEGY_APPLIED, REASON_TRANSFORM_FAIL_OPEN,
    REASON_TRANSFORM_SEGMENTATION, REASON_TRANSFORM_SINK_ERROR,
    REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Clock, Controller, DomainResolver, IpFlowDecision, PacketSink};
use adpi_core::{
    RuleKey, ADAPTER_FAIL_OPEN_METRIC, MAX_FLOW_CAPACITY, MAX_HANDSHAKE_CAPACITY, MIN_FLOW_TTL,
};
use adpi_model::{
    AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, Protocol, StrategyId,
};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, tcp_checksum, PacketView,
    TCP_FLAG_PSH,
};
use adpi_strategies::{OutPacketKind, Strategy, StrategyProfile, TlsRecordSplitProfile};
use proptest::prelude::*;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

/// Controller, который считает вызовы решений и записывает аудит.
///
/// Счётчик нужен, чтобы тесты доказывали, что ветка pipeline действительно
/// выполнилась, а не совпала с более ранним direct-выходом.
struct TestController {
    decision: Decision,
    require_domain: bool,
    allowed: Option<DomainName>,
    ip: Option<(Ipv4Addr, Decision)>,
    mismatch: Option<(Ipv4Addr, Decision)>,
    panic_ip: bool,
    decides: Cell<usize>,
    ip_decides: Cell<usize>,
    completes: Cell<usize>,
    events: RefCell<Vec<AuditEvent>>,
    outcomes: RefCell<Vec<RuleKey>>,
    bans: RefCell<Vec<BanRecord>>,
}

/// Один бан, переданный controller'у через note_verdict_ban.
#[derive(Clone, Debug, PartialEq)]
struct BanRecord {
    rule: RuleKey,
    ip: Ipv4Addr,
    strategy: StrategyId,
    kind: adpi_core::verdicts::Verdict,
    until: Duration,
}

impl TestController {
    fn apply(strategy: impl Into<String>) -> Self {
        Self {
            decision: Decision::Apply(StrategyId::new(strategy)),
            require_domain: true,
            ..Self::default()
        }
    }

    /// Применяет стратегию только к одному домену: остальные получают Direct.
    fn apply_to(domain: &str, strategy: impl Into<String>) -> Self {
        Self {
            allowed: Some(DomainName::parse(domain).expect("valid test domain")),
            ..Self::apply(strategy)
        }
    }

    fn always(decision: Decision) -> Self {
        Self {
            decision,
            require_domain: false,
            ..Self::default()
        }
    }

    /// Applies a strategy through the IPv4 seam for exactly one address.
    fn ip_apply(mut self, ip: Ipv4Addr, strategy: impl Into<String>) -> Self {
        self.ip = Some((ip, Decision::Apply(StrategyId::new(strategy))));
        self
    }

    /// Returns an IPv4 decision for another address than the requested one.
    fn ip_mismatch(mut self, returned: Ipv4Addr, strategy: impl Into<String>) -> Self {
        self.mismatch = Some((returned, Decision::Apply(StrategyId::new(strategy))));
        self
    }

    /// Panics inside the IPv4 decision seam.
    fn ip_panic(mut self) -> Self {
        self.panic_ip = true;
        self
    }

    fn ip_decisions(&self) -> usize {
        self.ip_decides.get()
    }

    fn decisions(&self) -> usize {
        self.decides.get()
    }

    fn completes(&self) -> usize {
        self.completes.get()
    }

    fn events(&self) -> std::cell::Ref<'_, Vec<AuditEvent>> {
        self.events.borrow()
    }

    fn reasons(&self) -> Vec<String> {
        self.events
            .borrow()
            .iter()
            .filter_map(|event| event.reason.clone())
            .collect()
    }

    fn outcomes(&self) -> std::cell::Ref<'_, Vec<RuleKey>> {
        self.outcomes.borrow()
    }

    fn bans(&self) -> std::cell::Ref<'_, Vec<BanRecord>> {
        self.bans.borrow()
    }
}

impl Default for TestController {
    fn default() -> Self {
        Self {
            decision: Decision::Direct,
            require_domain: false,
            allowed: None,
            ip: None,
            mismatch: None,
            panic_ip: false,
            decides: Cell::new(0),
            ip_decides: Cell::new(0),
            completes: Cell::new(0),
            events: RefCell::new(Vec::new()),
            outcomes: RefCell::new(Vec::new()),
            bans: RefCell::new(Vec::new()),
        }
    }
}

impl Controller for TestController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        self.decides.set(self.decides.get() + 1);
        if self.require_domain && domain.is_none() {
            return Decision::Direct;
        }
        if self
            .allowed
            .as_ref()
            .is_some_and(|allowed| domain != Some(allowed))
        {
            return Decision::Direct;
        }
        self.decision.clone()
    }

    fn decide_ip(
        &mut self,
        _flow: &FlowKey,
        ip: Ipv4Addr,
        _now: Duration,
    ) -> Option<IpFlowDecision> {
        self.ip_decides.set(self.ip_decides.get() + 1);
        if self.panic_ip {
            panic!("test-only IPv4 policy panic");
        }
        if let Some((returned, decision)) = &self.mismatch {
            return Some(IpFlowDecision::new(*returned, decision.clone()));
        }
        let (expected, decision) = self.ip.as_ref()?;
        if *expected != ip {
            return None;
        }
        Some(IpFlowDecision::new(ip, decision.clone()))
    }

    fn record_outcome_for_key_with_probe(
        &mut self,
        _flow: &FlowKey,
        key: &RuleKey,
        _strategy: &StrategyId,
        _outcome: adpi_core::traits::HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
        _ownership: adpi_core::traits::FlowProbeOwnership,
    ) {
        self.outcomes.borrow_mut().push(key.clone());
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.completes.set(self.completes.get() + 1);
    }

    fn note_verdict_ban(
        &mut self,
        rule: &RuleKey,
        ip: Ipv4Addr,
        strategy: &StrategyId,
        kind: adpi_core::verdicts::Verdict,
        until: Duration,
    ) {
        self.bans.borrow_mut().push(BanRecord {
            rule: rule.clone(),
            ip,
            strategy: strategy.clone(),
            kind,
            until,
        });
    }
}

fn split_strategy() -> Strategy {
    Strategy::tcp_split(StrategyId::new("split"), 5).expect("valid split profile")
}

fn config() -> PipelineConfig {
    PipelineConfig {
        strategies: vec![split_strategy()].into(),
        ..PipelineConfig::default()
    }
}

#[test]
fn unknown_domain_is_forwarded_unchanged() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::UNKNOWN_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"));

    assert_eq!(
        pipeline.run_next().expect("SYN is processed"),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().expect("packet is processed"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(
        pipeline.sink().sent(),
        &[syn, expected],
        "an unlisted Host must not be transformed"
    );
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "the Host is classified and policy declines it"
    );
    assert_eq!(pipeline.controller().reasons(), Vec::<String>::new());
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn known_domain_applies_the_selected_strategy() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    match pipeline.run_next().expect("packet is processed") {
        PipelineStep::Injected(plan) => {
            assert_eq!(plan.original, input);
            assert_eq!(plan.outputs.len(), 2);
            assert!(plan.fake_packets.is_empty());
        }
        other => panic!("expected injected plan, got {other:?}"),
    }
    assert_eq!(pipeline.sink().len(), 3);
}
#[test]
fn malformed_packet_is_forwarded_unchanged() {
    let input = generate::not_ip();
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("malformed packet fails open"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
}

#[test]
fn udp_packet_is_forwarded_byte_for_byte() {
    let input = generate::udp_dns();
    let expected = input.clone();

    let view = adpi_packet::PacketView::parse(&expected.bytes, &expected.addr)
        .expect("fixture is a well-formed IPv4/UDP packet");
    assert!(view.udp().is_some(), "the fixture must parse as UDP");
    assert!(!view.is_tcp(), "UDP must never take the TCP mutation path");

    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Apply(StrategyId::new(
        "split",
    ))));

    assert_eq!(
        pipeline
            .run_next()
            .expect("UDP is outside the mutation scope"),
        PipelineStep::Forwarded(expected.clone())
    );
    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 1, "exactly one datagram reaches the sink");
    assert_eq!(
        sent[0].bytes, expected.bytes,
        "UDP bytes must be preserved, not rewritten"
    );
    assert_eq!(
        sent[0], expected,
        "the whole captured record, address included, is unchanged"
    );
}

#[test]
fn maintenance_mode_forces_direct() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));
    pipeline.pause();

    assert_eq!(
        pipeline.run_next().expect("paused pipeline forwards"),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().expect("paused pipeline forwards"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "maintenance must not consult policy"
    );
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn quarantine_decision_forces_direct() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Quarantine(
        Duration::from_secs(60),
    )));

    assert_eq!(
        pipeline.run_next().expect("SYN is forwarded"),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().expect("quarantined flow forwards"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "quarantine is decided once for the classified segment"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn zero_time_budget_forces_direct() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_budget: Duration::ZERO,
            ..config()
        },
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        pipeline.run_next().expect("SYN is forwarded"),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().expect("timeout fails open"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "the budget is checked before policy"
    );
    assert_eq!(metrics.counter(METRIC_TIME_BUDGET_EXCEEDED), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN),
        0,
        "an intentional timeout is direct, not fail-open"
    );
}

#[test]
fn failed_transform_send_falls_back_to_original() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FailAtSink {
            fail_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        pipeline.run_next().expect("sink failure falls back"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().packets, vec![syn, expected]);
}
#[test]
fn forwarded_original_is_not_resent_after_a_sink_error() {
    let input = generate::not_ip();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FailAtSink {
            fail_at: 1,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::None,
            ..
        })
    ));
    assert_eq!(
        pipeline.sink().calls,
        1,
        "an ambiguous sink error must not trigger a duplicate original send"
    );
    assert!(pipeline.sink().packets.is_empty());
}

#[test]
fn source_failure_is_reported_without_inventing_a_packet() {
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::failing_after(Vec::new(), 0),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    assert!(matches!(pipeline.run_next(), Err(PipelineError::Source(_))));
    assert!(pipeline.sink().is_empty());
}

#[test]
fn shutdown_stops_reading_the_source() {
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([generate::http_get(generate::ALLOWED_HOST, 1)]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    pipeline.shutdown();

    assert_eq!(
        pipeline.run_next().expect("shutdown is clean"),
        PipelineStep::Shutdown
    );
    assert!(pipeline.sink().is_empty());
}

struct ScriptedClock {
    times: std::cell::RefCell<VecDeque<Duration>>,
}

impl ScriptedClock {
    fn new(times: impl IntoIterator<Item = Duration>) -> Self {
        Self {
            times: std::cell::RefCell::new(times.into_iter().collect()),
        }
    }
}

impl adpi_core::Clock for ScriptedClock {
    fn now(&self) -> Duration {
        self.times
            .borrow_mut()
            .pop_front()
            .unwrap_or(Duration::ZERO)
    }

    fn wall_clock_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

struct FailAtSink {
    fail_at: usize,
    calls: usize,
    packets: Vec<PacketRecord>,
}

impl PacketSink for FailAtSink {
    type Error = ();

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.calls += 1;
        if self.calls == self.fail_at {
            return Err(());
        }
        self.packets.push(packet.clone());
        Ok(())
    }
}

#[test]
fn timeout_keeps_the_whole_flow_direct() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let controller = TestController::apply("split");
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_budget: Duration::from_millis(5),
            ..config()
        },
        FakePacketSource::new([syn.clone(), input.clone(), input.clone()]),
        FakePacketSink::new(),
        ScriptedClock::new([
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_millis(10),
            Duration::from_millis(20),
        ]),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "the over-budget segment must be forwarded unchanged"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "the marked flow stays direct for the next segment"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, input.clone(), input]);
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "an over-budget flow never reaches policy"
    );
    assert_eq!(metrics.counter(METRIC_TIME_BUDGET_EXCEEDED), 1);
    assert_eq!(
        metrics.counter(METRIC_STICKY_DIRECT),
        1,
        "the second segment must take the sticky branch"
    );
    assert_eq!(metrics.counter(METRIC_DIRECT), 3);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

struct FreshOnlyResolver;

impl DomainResolver for FreshOnlyResolver {
    fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
        None
    }

    fn by_ip_at(&self, _ip: IpAddr, now_ms: u64) -> Option<DomainName> {
        (now_ms >= 1_700_000_000_000)
            .then(|| DomainName::parse("fresh.example").expect("valid domain"))
    }
}

#[test]
fn pipeline_uses_the_freshness_aware_resolver_contract() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        FreshOnlyResolver,
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let events = pipeline.controller().events.borrow();
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some("fresh.example")
    );
}

#[test]
fn stale_pin_on_reused_flow_is_released() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1_000, 0x02, b"");
    let first = generate::http_get(generate::ALLOWED_HOST, 1_001);
    let second_syn = generate::tcp_packet(generate::HTTP_PORT, 5_000, 0x02, b"");
    let second = generate::http_get(generate::ALLOWED_HOST, 5_001);
    let metrics = FakeMetrics::new();
    let stale = Duration::from_secs(200);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, first, second_syn, second]),
        FakePacketSink::new(),
        ScriptedClock::new([
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            stale,
            stale,
            stale,
        ]),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(pipeline.run_next().unwrap(), PipelineStep::Injected(_)),
        "a pin older than flow_ttl must not swallow the new connection"
    );
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 2);
}

#[test]
fn new_isn_resets_sticky_direct_after_timeout() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1_000, 0x02, b"");
    let first = generate::http_get(generate::ALLOWED_HOST, 1_001);
    let second_syn = generate::tcp_packet(generate::HTTP_PORT, 5_000, 0x02, b"");
    let second = generate::http_get(generate::ALLOWED_HOST, 5_001);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_budget: Duration::from_millis(5),
            ..config()
        },
        FakePacketSource::new([syn, first, second_syn, second]),
        FakePacketSink::new(),
        ScriptedClock::new([
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(20),
            Duration::from_millis(20),
        ]),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(metrics.counter(METRIC_TIME_BUDGET_EXCEEDED), 1);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(pipeline.run_next().unwrap(), PipelineStep::Injected(_)),
        "a new ISN must clear the timeout sticky and transform the new flow"
    );
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    assert_eq!(metrics.counter(METRIC_DIRECT), 3);
}

#[test]
fn resolver_cache_can_classify_a_flow_without_sni_or_host() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let mut resolver = InMemoryResolver::new();
    resolver.insert(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
    );
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}
#[test]
fn known_domain_with_direct_decision_is_forwarded() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Direct));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "a classified flow must consult the controller"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn probe_decision_applies_the_strategy() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(ProbeController);

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}
struct PanicPolicyController;

impl Controller for PanicPolicyController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn decide_at(
        &mut self,
        _flow: &FlowKey,
        _domain: Option<&DomainName>,
        _now: Duration,
    ) -> Decision {
        panic!("policy failure")
    }

    fn observe(&self, _event: &AuditEvent) {}
}

struct PanicObserverController;

impl Controller for PanicObserverController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Apply(StrategyId::new("split"))
    }

    fn observe(&self, _event: &AuditEvent) {
        panic!("audit failure")
    }
}

struct PanicMetrics;

impl adpi_core::Metrics for PanicMetrics {
    fn increment(&self, _metric: &str, _delta: u64) {
        panic!("metrics failure")
    }

    fn observe(&self, _metric: &str, _value: Duration) {}
}

#[test]
fn fail_open_plan_is_forwarded_once_without_applied_audit() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(
        pipeline.sink().sent(),
        &[syn, expected],
        "the fail-open plan must deliver the original exactly once"
    );
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_TRANSFORM_FAIL_OPEN.to_owned()]
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_SINK), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn audit_records_strategy_applied_only_after_success() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_STRATEGY_APPLIED.to_owned()]
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn audit_records_fail_open_after_first_output_failure() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FailAtSink {
            fail_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(
        pipeline.sink().packets,
        vec![syn, expected],
        "after a failed first output only the original is delivered"
    );
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_TRANSFORM_FAIL_OPEN.to_owned()]
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 1);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
}

#[test]
fn partial_sink_error_reports_delivery_state() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FailAtSink {
            fail_at: 3,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::Partial(1),
            ..
        })
    ));
}

#[test]
fn tls_client_hello_is_transformed_end_to_end() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(pipeline.sink().len(), 3);
}

#[test]
fn fake_packets_are_sent_before_real_outputs() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::fake_tls(
        StrategyId::new("fake"),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
        3,
    )
    .unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let sent = pipeline.sink().sent();
    assert!(sent[1].addr.impostor, "fake packet must be sent first");
    assert!(!sent[2].addr.impostor, "real output must follow fake");
}

#[test]
fn duplicate_tls_segment_is_forwarded_without_second_mutation() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(pipeline.sink().len(), 4);
}

#[test]
fn reordered_tls_tail_is_classified_but_cannot_transform() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let parts = generate::tcp_segments(&payload, 443, 1, 20);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let metrics = FakeMetrics::new();
    let expected = vec![
        syn.clone(),
        parts[0].clone(),
        parts[2].clone(),
        parts[1].clone(),
        parts[3].clone(),
    ];
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(expected.clone()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    while pipeline.run_next().unwrap() != PipelineStep::Shutdown {}
    assert_eq!(pipeline.sink().sent(), expected.as_slice());
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "a reassembled domain must not consume a strategy decision"
    );
    assert!(
        pipeline.controller().events().is_empty(),
        "an out-of-order hold is flushed without a policy decision"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        1,
        "the held packet was released unchanged by the fail-open flush"
    );
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN_TRANSFORM),
        0,
        "reassembly unavailability is not a transform failure"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn panicking_metrics_do_not_drop_the_packet() {
    let input = generate::not_ip();
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        FakeClock::new(),
        PanicMetrics,
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
    assert_eq!(pipeline.sink().len(), 1);
}

#[test]
fn panicking_policy_fails_open_to_original() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicPolicyController);

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected)
    );
}

#[test]
fn panicking_observer_does_not_break_injection() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicObserverController);

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
}

struct ProbeController;

impl Controller for ProbeController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Probe(StrategyId::new("split"))
    }

    fn observe(&self, _event: &AuditEvent) {}
}

#[test]
fn flow_overflow_forwards_without_consulting_the_controller() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut overflow = Pipeline::new(
        PipelineConfig {
            flow_capacity: 0,
            ..config()
        },
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        overflow.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        overflow.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone())
    );
    assert_eq!(overflow.sink().sent(), &[syn, input]);
    assert_eq!(overflow.controller().decisions(), 0);
    assert_eq!(metrics.counter(METRIC_FLOW_OVERFLOW), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn unknown_strategy_forwards_and_releases_the_flow() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut unknown = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Apply(StrategyId::new(
        "missing",
    ))));

    assert!(matches!(
        unknown.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        unknown.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone())
    );
    assert_eq!(unknown.sink().sent(), &[syn, input]);
    assert_eq!(
        unknown.controller().decisions(),
        1,
        "only the classified data segment is decided"
    );
    assert_eq!(metrics.counter(METRIC_UNKNOWN_STRATEGY), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn partial_transform_send_does_not_resend_the_original() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FailAtSink {
            fail_at: 3,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::Partial(1),
            ..
        })
    ));
    assert_eq!(pipeline.sink().packets.len(), 2);
}

/// Resolver с управляемым ответом и счётчиком обращений.
///
/// Счётчик показывает, спрашивал ли pipeline кэш вообще: если by_ip не
/// вызывался, домен пришёл из SNI или Host, а не из resolver.
struct CountingResolver {
    domain: DomainName,
    enabled: Rc<Cell<bool>>,
    calls: Rc<Cell<usize>>,
}

impl DomainResolver for CountingResolver {
    fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
        self.calls.set(self.calls.get() + 1);
        if self.enabled.get() {
            Some(self.domain.clone())
        } else {
            None
        }
    }
}

fn counting_resolver(
    domain: &str,
    enabled: bool,
) -> (CountingResolver, Rc<Cell<bool>>, Rc<Cell<usize>>) {
    let enabled = Rc::new(Cell::new(enabled));
    let calls = Rc::new(Cell::new(0));
    let resolver = CountingResolver {
        domain: DomainName::parse(domain).unwrap(),
        enabled: Rc::clone(&enabled),
        calls: Rc::clone(&calls),
    };
    (resolver, enabled, calls)
}

#[test]
fn resolver_does_not_preempt_later_sni_or_host() {
    let request = generate::http_request_payload(generate::ALLOWED_HOST);
    let segments = generate::tcp_segments(&request, generate::HTTP_PORT, 2, 13);
    assert_eq!(
        segments.len(),
        3,
        "the request is spread over three segments"
    );
    let (resolver, _, calls) = counting_resolver("cdn.example", true);
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    for index in 0..3 {
        assert!(
            matches!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(_)),
            "segment {index} alone cannot be transformed and must fail open"
        );
    }

    let events = pipeline.controller().events();
    assert_eq!(
        events.len(),
        1,
        "the reassembled Host classifies the flow once"
    );
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some(generate::ALLOWED_HOST),
        "Host must beat the resolver cache for the same IP"
    );
    assert_eq!(
        calls.get(),
        0,
        "resolver must not preempt a request that is still being reassembled"
    );
}

#[test]
fn segmented_client_hello_keeps_sni_over_resolver_for_the_same_ip() {
    let hello = generate::tls_client_hello_payload("real.example");
    let segments = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 25);
    assert_eq!(
        segments.len(),
        3,
        "the ClientHello is spread over three segments"
    );
    let (resolver, _, calls) = counting_resolver("cdn.example", true);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 55).unwrap()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    for index in 0..3 {
        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Held,
            "segment {index} is held until the record is complete"
        );
    }
    while pipeline.run_next().unwrap() != PipelineStep::Shutdown {}

    let events = pipeline.controller().events();
    assert_eq!(
        events.len(),
        1,
        "the reassembled SNI classifies the flow once"
    );
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some("real.example"),
        "SNI must beat the resolver cache for the same IP"
    );
    assert_eq!(
        calls.get(),
        0,
        "resolver must not preempt a ClientHello that is still being reassembled"
    );
}

#[test]
fn segmented_client_hello_keeps_sni_without_resolver_cache() {
    let hello = generate::tls_client_hello_payload("real.example");
    let segments = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 25);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 55).unwrap()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    for index in 0..3 {
        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Held,
            "segment {index} is held until the record is complete"
        );
    }
    let mut injected = 0;
    loop {
        match pipeline.run_next().unwrap() {
            PipelineStep::Shutdown => break,
            PipelineStep::Injected(_) => injected += 1,
            _ => {}
        }
    }
    assert_eq!(injected, 2, "the whole message is split into two pieces");

    let events = pipeline.controller().events();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some("real.example")
    );
}

#[test]
fn resolver_filled_mid_stream_does_not_classify_later_segments() {
    let (resolver, enabled, calls) = counting_resolver("cdn.example", false);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 100, 0x02, b"");
    let application_data = [0x17, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    let first = generate::tcp_packet(generate::HTTPS_PORT, 101, 0x18, &application_data);
    let second = generate::tcp_packet(generate::HTTPS_PORT, 114, 0x18, &[0xaa; 16]);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, first, second.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        calls.get(),
        1,
        "only the first data segment may consult the resolver"
    );

    enabled.set(true);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second),
        "a resolver entry that appeared mid-stream must not mutate the flow"
    );
    assert_eq!(
        calls.get(),
        1,
        "later segments must not consult the resolver"
    );
    let events = pipeline.controller().events();
    assert!(
        events.is_empty(),
        "no decision, transform or fail-open audit may fire from a later segment: {events:?}"
    );
    assert_eq!(pipeline.sink().len(), 3);
}

#[test]
fn ip_literal_host_is_not_replaced_by_resolver_cache() {
    let (resolver, _, calls) = counting_resolver(generate::ALLOWED_HOST, true);
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
    let input = generate::http_get("1.2.3.4", 2);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "an IP-literal Host is not a domain and must stay direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        calls.get(),
        0,
        "an IP-literal Host must not trigger resolver fallback"
    );
    assert_eq!(pipeline.controller().decisions(), 0);
    assert!(pipeline.controller().events().is_empty());
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn ip_literal_sni_is_not_replaced_by_resolver_cache() {
    let (resolver, _, calls) = counting_resolver(generate::ALLOWED_HOST, true);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let input = generate::tls_client_hello("1.2.3.4", 2);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "an IP-literal SNI is not a domain and must stay direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        calls.get(),
        0,
        "an IP-literal SNI must not trigger resolver fallback"
    );
    assert_eq!(pipeline.controller().decisions(), 0);
    assert!(pipeline.controller().events().is_empty());
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn ip_literal_host_forms_never_reach_resolver_or_strategy() {
    for host in [
        "1.2.3.4.",
        "[::1]",
        "[2001:db8::1]",
        "[2001:db8::1]:8443",
        "2001:db8::1",
        "::1",
    ] {
        let (resolver, _, calls) = counting_resolver(generate::ALLOWED_HOST, true);
        let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
        let input = generate::http_get(host, 2);
        let expected = input.clone();
        let mut pipeline = Pipeline::new(
            config(),
            FakePacketSource::new([syn.clone(), input]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            resolver,
        )
        .with_controller(TestController::apply("split"));

        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(syn.clone())
        );
        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(expected.clone()),
            "Host {host} is an IP literal, not a domain strategy target"
        );
        assert_eq!(pipeline.sink().sent(), &[syn, expected]);
        assert_eq!(
            calls.get(),
            0,
            "Host {host} must not trigger resolver fallback"
        );
        assert_eq!(pipeline.controller().decisions(), 0);
        assert!(pipeline.controller().events().is_empty());
    }
}

#[test]
fn ip_literal_sni_forms_never_reach_resolver_or_strategy() {
    for host in ["1.2.3.4.", "[::1]", "[2001:db8::1]:8443", "2001:db8::1"] {
        let (resolver, _, calls) = counting_resolver(generate::ALLOWED_HOST, true);
        let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
        let input = generate::tls_client_hello(host, 2);
        let expected = input.clone();
        let mut pipeline = Pipeline::new(
            config(),
            FakePacketSource::new([syn.clone(), input]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            resolver,
        )
        .with_controller(TestController::apply("split"));

        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(syn.clone())
        );
        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(expected.clone()),
            "SNI {host} is an IP literal, not a domain strategy target"
        );
        assert_eq!(pipeline.sink().sent(), &[syn, expected]);
        assert_eq!(
            calls.get(),
            0,
            "SNI {host} must not trigger resolver fallback"
        );
        assert_eq!(pipeline.controller().decisions(), 0);
        assert!(pipeline.controller().events().is_empty());
    }
}

#[test]
fn trailing_dot_fqdn_still_beats_the_resolver_cache() {
    let (resolver, _, calls) = counting_resolver("cdn.example", true);
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
    let input = generate::http_get("Example.COM.", 2);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    let events = pipeline.controller().events();
    assert_eq!(
        events[0].domain.as_ref().map(DomainName::as_str),
        Some(generate::ALLOWED_HOST)
    );
    assert_eq!(
        calls.get(),
        0,
        "a trailing-dot FQDN is a domain and must beat the cache"
    );
}

/// Копирует пакет на другой клиентский порт, сохраняя остальной пятикортеж.
fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(packet.bytes_mut()).expect("valid IPv4 header");
    adpi_packet::fix_tcp_checksum(packet.bytes_mut()).expect("valid TCP segment");
    packet
}

/// Sink, который отказывает на каждом вызове начиная с fail_from.
struct FailingFromSink {
    fail_from: usize,
    calls: usize,
    packets: Vec<PacketRecord>,
}

impl PacketSink for FailingFromSink {
    type Error = ();

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.calls += 1;
        if self.calls >= self.fail_from {
            return Err(());
        }
        self.packets.push(packet.clone());
        Ok(())
    }
}

/// Sink, который паникует на каждом вызове.
struct PanicSink;

impl PacketSink for PanicSink {
    type Error = ();

    fn send(&mut self, _packet: &PacketRecord) -> Result<(), Self::Error> {
        panic!("sink failure")
    }
}

/// Clock, который паникует вместо возврата времени.
struct PanicClock;

impl Clock for PanicClock {
    fn now(&self) -> Duration {
        panic!("clock failure")
    }

    fn wall_clock_ms(&self) -> u64 {
        panic!("wall clock failure")
    }
}

/// Clock с рабочим monotonic временем и паникующим wall clock.
struct WallPanicClock;

impl Clock for WallPanicClock {
    fn now(&self) -> Duration {
        Duration::from_millis(10)
    }

    fn wall_clock_ms(&self) -> u64 {
        panic!("wall clock failure")
    }
}

#[test]
fn wall_clock_panic_makes_freshness_unknown_and_skips_the_cache() {
    let (resolver, _, calls) = counting_resolver(generate::ALLOWED_HOST, true);
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1, 0x02, b"");
    let request = generate::tcp_packet(generate::HTTP_PORT, 2, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let expected = request.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), request]),
        FakePacketSink::new(),
        WallPanicClock,
        metrics.clone(),
        resolver,
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone()),
        "an unknown wall clock means unknown freshness, so the packet goes direct"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, expected]);
    assert_eq!(
        calls.get(),
        0,
        "resolver fallback must be skipped when freshness is unknown"
    );
    assert_eq!(pipeline.controller().decisions(), 0);
    assert!(pipeline.controller().events().is_empty());
    assert_eq!(metrics.counter(METRIC_CLOCK_ERRORS), 1);
}

#[test]
fn decision_audit_counts_a_wall_clock_panic() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        WallPanicClock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        metrics.counter(METRIC_CLOCK_ERRORS),
        1,
        "a panicking wall clock in the decision audit must be counted, not hidden"
    );
    let events = pipeline.controller().events();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].timestamp_ms, 0,
        "0 marks an unknown wall-clock timestamp instead of inventing now"
    );
    assert_eq!(events[0].reason.as_deref(), Some(REASON_STRATEGY_APPLIED));
}

#[test]
fn fake_packet_failure_falls_back_to_the_original_once() {
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 0, 0x02, b"");
    let input = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let strategy = Strategy::fake_tls(
        StrategyId::new("fake"),
        DomainName::parse(generate::ALLOWED_HOST).unwrap(),
        3,
    )
    .unwrap();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn.clone(), input]),
        FailAtSink {
            fail_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(
        pipeline.sink().packets,
        vec![syn, expected],
        "the original is delivered once after the fake packet fails"
    );
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_TRANSFORM_FAIL_OPEN.to_owned()]
    );
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 1);
}

#[test]
fn noop_forward_failure_is_reported_as_a_sink_error() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let strategy = Strategy::tls_record_split(StrategyId::new("tls-split"), 5).unwrap();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, input]),
        FailingFromSink {
            fail_from: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::Sink {
            delivery: SinkDelivery::None,
            ..
        })
    ));
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_TRANSFORM_SINK_ERROR.to_owned()],
        "a no-op plan that never reached the wire is a sink error, not a fail-open success"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_SINK), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 0);
    assert_eq!(
        metrics.counter(METRIC_DIRECT),
        1,
        "only the SYN was delivered direct; the failed original was not"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 1);
}

#[test]
fn panicking_sink_does_not_unwind_and_is_reported() {
    let input = generate::not_ip();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        PanicSink,
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::SinkPanic {
            delivery: SinkDelivery::None
        })
    ));
    assert_eq!(metrics.counter(METRIC_SINK_PANICS), 1);
    assert_eq!(
        metrics.counter(METRIC_DIRECT),
        0,
        "a panicking sink delivered nothing, so nothing is direct"
    );
}

#[test]
fn panicking_clock_forwards_the_packet_without_unwinding() {
    let input = generate::not_ip();
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([input]),
        FakePacketSink::new(),
        PanicClock,
        metrics.clone(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("clock panic must not unwind"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[expected]);
    assert_eq!(metrics.counter(METRIC_CLOCK_ERRORS), 1);
}

#[test]
fn handshake_capacity_limit_is_hard_and_sticky() {
    let domain = generate::ALLOWED_HOST;
    let first_syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let first = generate::http_get(domain, 1);
    let second_syn = with_source_port(
        generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b""),
        51_516,
    );
    let second = with_source_port(generate::http_get(domain, 1), 51_516);
    let second_tail = with_source_port(generate::http_get(domain, 64), 51_516);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_capacity: 1,
            ..config()
        },
        FakePacketSource::new([
            first_syn.clone(),
            first.clone(),
            second_syn.clone(),
            second.clone(),
            second_tail.clone(),
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(first_syn.clone())
    );
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second_syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second.clone()),
        "the handshake limit must deny the second flow"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second_tail.clone()),
        "the denied flow stays direct instead of retrying"
    );

    let sent = pipeline.sink().sent();
    assert_eq!(
        sent.len(),
        6,
        "two SYNs, two split outputs and two forwarded segments"
    );
    assert_eq!(sent[0], first_syn);
    assert_eq!(sent[3], second_syn);
    assert_eq!(sent[4], second);
    assert_eq!(sent[5], second_tail);
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "the denied flow must not reach policy"
    );
    assert_eq!(metrics.counter(METRIC_HANDSHAKE_OVERFLOW), 1);
    assert_eq!(metrics.counter(METRIC_STICKY_DIRECT), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
}

#[test]
fn retransmitted_syn_with_the_same_isn_keeps_flow_state() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1000, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1001);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone(), syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone()),
        "a retransmitted SYN is not a new connection"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "the duplicate segment must not be transformed twice"
    );
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "the same-ISN retransmission keeps the classification"
    );
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

fn tls_segments_with_cuts(payload: &[u8], cuts: &[usize]) -> Vec<PacketRecord> {
    let mut boundaries = cuts.to_vec();
    boundaries.push(payload.len());
    let mut start = 0usize;
    boundaries
        .into_iter()
        .map(|end| {
            assert!(start < end && end <= payload.len(), "ordered TCP cut");
            let seq = 2u32
                .checked_add(u32::try_from(start).expect("test offset fits in u32"))
                .expect("test sequence fits in u32");
            let packet =
                generate::tcp_packet(generate::HTTPS_PORT, seq, 0x18, &payload[start..end]);
            start = end;
            packet
        })
        .collect()
}

fn tcp_packet_with_options(
    port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
    options: &[u8],
) -> PacketRecord {
    assert_eq!(options.len() % 4, 0, "TCP options are 32-bit aligned");
    let original = generate::tcp_packet(port, seq, flags, payload);
    let view = PacketView::parse(&original.bytes, &original.addr).unwrap();
    let ip_header_len = usize::from(view.ipv4().header_len);
    let tcp_header_len = usize::from(view.tcp().unwrap().header.header_len);
    let tcp_end = ip_header_len + tcp_header_len;
    let total_len = u16::try_from(tcp_end + options.len() + payload.len()).unwrap();
    let mut bytes = Vec::with_capacity(usize::from(total_len));
    bytes.extend_from_slice(&original.bytes[..tcp_end]);
    bytes[2..4].copy_from_slice(&total_len.to_be_bytes());
    bytes[ip_header_len + 12] = u8::try_from((tcp_header_len + options.len()) / 4).unwrap() << 4;
    bytes.extend_from_slice(options);
    bytes.extend_from_slice(payload);
    adpi_packet::fix_ipv4_checksum(&mut bytes).unwrap();
    adpi_packet::fix_tcp_checksum(&mut bytes).unwrap();
    PacketRecord::new(bytes, original.addr)
}

/// Строит входящий SYN-ACK с объявлением MSS.
///
/// Только SYN-ACK описывает приёмника клиентских сегментов; клиентский SYN
/// для этого не используется.
fn server_syn_ack(mss: u16) -> PacketRecord {
    let mut bytes = tcp_packet_with_options(
        generate::HTTPS_PORT,
        1_000,
        0x12,
        b"",
        &[2, 4, (mss >> 8) as u8, mss as u8],
    )
    .bytes()
    .to_vec();
    let (src_ip, dst_ip) = (bytes[12..16].to_vec(), bytes[16..20].to_vec());
    bytes[12..16].copy_from_slice(&dst_ip);
    bytes[16..20].copy_from_slice(&src_ip);
    let (src_port, dst_port) = (bytes[20..22].to_vec(), bytes[22..24].to_vec());
    bytes[20..22].copy_from_slice(&dst_port);
    bytes[22..24].copy_from_slice(&src_port);
    adpi_packet::fix_ipv4_checksum(&mut bytes).unwrap();
    adpi_packet::fix_tcp_checksum(&mut bytes).unwrap();
    PacketRecord::new(bytes, PacketAddr::inbound())
}

fn packet_tcp_payload(packet: &PacketRecord) -> &[u8] {
    PacketView::parse(&packet.bytes, &packet.addr)
        .expect("test packet is valid IPv4/TCP")
        .tcp_payload()
        .expect("test packet is TCP")
}

fn assert_packet_checksums(packet: &PacketRecord) {
    let view = PacketView::parse(&packet.bytes, &packet.addr).expect("valid output packet");
    let tcp_start = usize::from(view.ipv4().header_len);
    assert_eq!(
        &packet.bytes[10..12],
        &ipv4_header_checksum(&packet.bytes)
            .expect("valid IPv4 header")
            .to_be_bytes(),
        "IPv4 checksum must be repaired"
    );
    assert_eq!(
        &packet.bytes[tcp_start + 16..tcp_start + 18],
        &tcp_checksum(&packet.bytes)
            .expect("valid TCP packet")
            .to_be_bytes(),
        "TCP checksum must be repaired"
    );
}

fn assert_segmented_client_hello_flushed(
    strategy: Strategy,
    segments: Vec<PacketRecord>,
    expected_decisions: usize,
    expected_reason: Option<&str>,
) {
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut expected = vec![syn];
    expected.extend(segments);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(expected.clone()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("segment is processed") != PipelineStep::Shutdown {}
    assert_eq!(pipeline.sink().sent(), expected.as_slice());
    assert_eq!(pipeline.controller().decisions(), expected_decisions);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 1);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    match expected_reason {
        Some(reason) => assert_eq!(pipeline.controller().reasons(), vec![reason.to_owned()]),
        None => assert!(pipeline.controller().events().is_empty()),
    }
}

fn assert_abandoned_segmented_client_hello(segments: Vec<PacketRecord>) {
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut expected = vec![syn];
    expected.extend(segments);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(expected.clone()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    while pipeline.run_next().expect("segment is processed") != PipelineStep::Shutdown {}
    assert_eq!(pipeline.sink().sent(), expected.as_slice());
    assert_eq!(pipeline.controller().decisions(), 0);
    assert!(pipeline.controller().events().is_empty());
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

/// Запускает pipeline до Shutdown и возвращает все выпущенные планы.
fn drain_release(
    pipeline: &mut Pipeline<
        FakePacketSource,
        FakePacketSink,
        FakeClock,
        FakeMetrics,
        InMemoryResolver,
        TestController,
    >,
) -> Vec<PacketRecord> {
    let mut released = Vec::new();
    loop {
        match pipeline.run_next().expect("pipeline step") {
            PipelineStep::Injected(plan) => {
                assert_eq!(plan.outputs.len(), 1, "one packet per FIFO call");
                assert!(plan.fake_packets.is_empty());
                released.push(PacketRecord::new(
                    plan.outputs[0].bytes.clone(),
                    plan.outputs[0].address,
                ));
            }
            PipelineStep::Forwarded(packet) => released.push(packet),
            PipelineStep::Held | PipelineStep::Dropped => {}
            PipelineStep::Shutdown => break,
        }
    }
    released
}

#[test]
fn segmented_client_hello_is_released_whole_at_midsld() {
    let host = "www.youtube.com";
    let hello = generate::tls_client_hello_payload(host);
    let segments = tls_segments_with_cuts(&hello, &[25, 50]);
    assert_eq!(segments.len(), 3);
    let strategy = Strategy::tls_record_split_positions(
        StrategyId::new("split"),
        vec![adpi_strategies::TlsSplitPosition::MID_SLD],
    )
    .unwrap();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn.clone()];
    packets.extend(segments.clone());
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    let released = drain_release(&mut pipeline);
    let wire: Vec<u8> = released
        .iter()
        .flat_map(|packet| packet_tcp_payload(packet).to_vec())
        .collect();
    assert_eq!(wire, hello, "released bytes equal the captured ClientHello");
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_HELD), 3);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_RELEASED), 2);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    assert!(
        !pipeline
            .sink()
            .sent()
            .iter()
            .any(|packet| segments.contains(packet)),
        "the captured original segments are never forwarded"
    );

    let first = PacketView::parse(&released[0].bytes, &released[0].addr).unwrap();
    let second = PacketView::parse(&released[1].bytes, &released[1].addr).unwrap();
    let info = adpi_packet::client_hello_info(&hello).unwrap();
    let expected_split = info.host_name_offset + "www.".len() + "youtube".len() / 2;
    assert_eq!(
        second
            .tcp()
            .unwrap()
            .header
            .seq
            .wrapping_sub(first.tcp().unwrap().header.seq),
        expected_split as u32,
        "the split sits at midsld"
    );
    assert_eq!(first.tcp().unwrap().header.flags & TCP_FLAG_PSH, 0);
    assert_ne!(
        second.tcp().unwrap().header.flags & TCP_FLAG_PSH,
        0,
        "PSH stays on the final piece only"
    );
    for packet in &released {
        assert_packet_checksums(packet);
    }
}

#[test]
fn segmented_client_hello_split_at_record_end_stays_direct() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = tls_segments_with_cuts(&hello, &[25, 50]);
    for split_at in [hello.len(), hello.len() + 1] {
        let strategy = Strategy::tcp_split(StrategyId::new("split"), split_at).unwrap();
        assert_segmented_client_hello_flushed(
            strategy,
            segments.clone(),
            1,
            Some(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED),
        );
    }
}

#[test]
fn segmented_client_hello_with_unsupported_strategy_stays_direct() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = tls_segments_with_cuts(&hello, &[25, 50]);
    let strategy = Strategy::direct();
    assert_segmented_client_hello_flushed(
        strategy,
        segments,
        1,
        Some(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED),
    );
}

fn build_ml_kem_2048_client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let mut extensions = Vec::new();
    // Place a 1200-byte padding extension before SNI (so sniext+1 >= 681 for seqovl_681)
    // and ensure the total TLS record reaches 2048 bytes.
    let sni_list_len = 1 + 2 + name.len();
    let sni_ext_len = 4 + 2 + sni_list_len;
    let supported_versions_len = 4 + 3;
    let prefix_fixed = 5 + 4 + 2 + 32 + 1 + 4 + 2 + 2; // record + hs + ver + rand + sid + cs + comp + exts_len
    let pad_data_len = 2048_usize - (prefix_fixed + 4 + sni_ext_len + supported_versions_len);
    extensions.extend_from_slice(&0x0015_u16.to_be_bytes());
    extensions.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
    extensions.resize(extensions.len() + pad_data_len, 0x42);

    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    extensions.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&(name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::with_capacity(2048);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0); // session_id_len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len() as u32;
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    handshake.extend_from_slice(&hs_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    assert_eq!(record.len(), 2048);
    record
}

#[test]
fn replay_ml_kem_2048_hostfakesplit_transforms_without_fail_open() {
    let hello = build_ml_kem_2048_client_hello(generate::ALLOWED_HOST);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let segments = tls_segments_with_cuts(&hello, &[1400]);
    let mut packets = vec![syn];
    packets.extend(segments);
    let scenario = adpi_core::testing::ReplayScenario::new(packets);

    let strategy = Strategy::new(
        StrategyId::new("tls_hostfakesplit"),
        adpi_strategies::StrategyProfile::HostFakeSplit(
            adpi_strategies::HostFakeSplitProfile::new(adpi_strategies::HostFakeSplitOptions {
                fake_host: adpi_model::DomainName::parse("www.google.com").unwrap(),
                ttl: 8,
                auto_ttl: None,
                midhost: Some(adpi_strategies::TlsSplitPosition::MID_SLD),
                disorder_after: true,
                altorder: 0,
                nofake2: false,
                badsum: false,
                tcp_md5: false,
                ip_id_zero: false,
                ack_offset: 0,
            })
            .expect("valid hostfakesplit"),
        ),
    );

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(scenario.packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("segment is processed") != PipelineStep::Shutdown {}

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert!(
        !pipeline
            .controller()
            .reasons()
            .iter()
            .any(|r| r == REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED),
        "must not emit transform_unavailable_reassembled"
    );
    assert!(metrics.counter(METRIC_INJECTED) > 0);
    let sent = pipeline.sink().sent();
    assert!(
        sent.iter().any(|p| p.addr.impostor),
        "hostfakesplit must emit fake host impostor segments"
    );
}

#[test]
fn replay_ml_kem_2048_seqovl_681_transforms_without_fail_open() {
    let hello = build_ml_kem_2048_client_hello(generate::ALLOWED_HOST);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let segments = tls_segments_with_cuts(&hello, &[1400]);
    let mut packets = vec![syn];
    packets.extend(segments);
    let scenario = adpi_core::testing::ReplayScenario::new(packets);

    let split = adpi_strategies::TlsRecordSplitProfile::with_positions(vec![
        adpi_strategies::TlsSplitPosition::from_name("sniext+1").expect("sniext+1"),
    ])
    .expect("positions")
    .with_desync(true, 681)
    .expect("desync")
    .with_seqovl_pattern(adpi_strategies::SeqOvlPattern::Google)
    .expect("google pattern");
    let strategy = Strategy::new(
        StrategyId::new("tls_seqovl_681"),
        adpi_strategies::StrategyProfile::Composite(
            adpi_strategies::CompositeProfile::new(None, Some(split)).expect("composite"),
        ),
    );

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(scenario.packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("segment is processed") != PipelineStep::Shutdown {}

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert!(
        !pipeline
            .controller()
            .reasons()
            .iter()
            .any(|r| r == REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED),
        "must not emit transform_unavailable_reassembled"
    );
    assert!(metrics.counter(METRIC_INJECTED) > 0);
    // SYN + at least 2 transformed TLS segments (sliced to MSS)
    assert!(pipeline.sink().sent().len() >= 3);
}

#[test]
fn replay_seqovl_disorder_preserves_psh_on_logically_last_chunk_when_split_by_mss() {
    // Build a 2048B ClientHello where SNI starts well before the end so the
    // logically last segment after `sniext+1` is > 300B (exceeds MSS = 300).
    let hello = build_ml_kem_2048_client_hello(generate::ALLOWED_HOST);
    let mut name_info_buf = Vec::new();
    // Place padding AFTER SNI instead so the logically last piece after `sniext+1`
    // is > 1000B and definitely gets split into multiple MSS=300 chunks.
    {
        let name = generate::ALLOWED_HOST.as_bytes();
        let sni_list_len = 1 + 2 + name.len();
        let sni_ext_len = 4 + 2 + sni_list_len;
        let supported_versions_len = 4 + 3;
        let prefix_fixed = 5 + 4 + 2 + 32 + 1 + 4 + 2 + 2;
        let pad_after_len = 2048_usize - (prefix_fixed + sni_ext_len + 4 + supported_versions_len);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
        exts.extend_from_slice(&0x0015_u16.to_be_bytes());
        exts.extend_from_slice(&(pad_after_len as u16).to_be_bytes());
        exts.resize(exts.len() + pad_after_len, 0x33);
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        let mut body = Vec::with_capacity(2048);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let hs_len = body.len() as u32;
        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        name_info_buf.extend_from_slice(&[0x16, 0x03, 0x01]);
        name_info_buf.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        name_info_buf.extend_from_slice(&hs);
    }
    assert_eq!(name_info_buf.len(), hello.len());

    // Build SYN with MSS = 300 option so pipeline slices the logically last
    // segment into multiple chunks.
    let syn_pkt = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let syn_pkt = {
        let mut bytes = syn_pkt.bytes.as_ref().clone();
        // Append TCP MSS option (kind=2, len=4, value=300) to the SYN packet.
        let ip_len = ((bytes[0] & 0x0f) as usize) * 4;
        bytes.extend_from_slice(&[2, 4, 0x01, 0x2c]);
        let total = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&total.to_be_bytes());
        bytes[ip_len + 12] = 0x60; // data offset = 6 (24 bytes)
        adpi_packet::fix_ipv4_checksum(&mut bytes).expect("fix ipv4 checksum");
        adpi_packet::fix_tcp_checksum(&mut bytes).expect("fix tcp checksum");
        PacketRecord::new(bytes, syn_pkt.addr)
    };
    let segments = tls_segments_with_cuts(&name_info_buf, &[1400]);
    // Verify last segment has PSH (0x18).
    let last_view = PacketView::parse(&segments[1].bytes, &segments[1].addr).unwrap();
    assert_ne!(last_view.tcp().unwrap().header.flags & TCP_FLAG_PSH, 0);

    let mut packets = vec![syn_pkt];
    packets.extend(segments);
    let scenario = adpi_core::testing::ReplayScenario::new(packets);

    let split = adpi_strategies::TlsRecordSplitProfile::with_positions(vec![
        adpi_strategies::TlsSplitPosition::from_name("sniext+1").expect("sniext+1"),
    ])
    .expect("positions")
    .with_desync(true, 681)
    .expect("desync")
    .with_seqovl_pattern(adpi_strategies::SeqOvlPattern::Google)
    .expect("google pattern");
    let strategy = Strategy::new(
        StrategyId::new("tls_seqovl_681"),
        adpi_strategies::StrategyProfile::TlsRecordSplit(split),
    );

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(scenario.packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("segment is processed") != PipelineStep::Shutdown {}

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    let sent = pipeline.sink().sent();
    // Skip SYN packet at index 0.
    let tls_pkts = &sent[1..];
    assert!(
        tls_pkts.len() > 2,
        "logically last segment must be sliced into multiple MSS=300 chunks"
    );

    let mut psh_indices = Vec::new();
    let mut max_end_seq = 0_u32;
    let mut max_end_idx = 0_usize;
    for (idx, pkt) in tls_pkts.iter().enumerate() {
        assert_packet_checksums(pkt);
        let view = PacketView::parse(&pkt.bytes, &pkt.addr).unwrap();
        let tcp = view.tcp().unwrap();
        let end_seq = tcp.header.seq.wrapping_add(tcp.payload.len() as u32);
        if idx == 0
            || (end_seq != max_end_seq && end_seq.wrapping_sub(max_end_seq) < 0x8000_0000)
        {
            max_end_seq = end_seq;
            max_end_idx = idx;
        }
        if tcp.header.flags & TCP_FLAG_PSH != 0 {
            psh_indices.push(idx);
        }
    }
    assert_eq!(
        psh_indices.len(),
        1,
        "exactly one chunk must carry TCP_FLAG_PSH, got {psh_indices:?}"
    );
    assert_eq!(
        psh_indices[0], max_end_idx,
        "TCP_FLAG_PSH must stay on the logically last chunk"
    );
}

#[test]
fn out_of_order_segmented_client_hello_is_flushed_in_capture_order() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let parts = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 20);
    let segments = vec![
        parts[0].clone(),
        parts[2].clone(),
        parts[1].clone(),
        parts[3].clone(),
    ];
    assert_segmented_client_hello_flushed(split_strategy(), segments, 0, None);
}

#[test]
fn overlapping_segmented_client_hello_is_flushed_in_capture_order() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = vec![
        generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..20]),
        generate::tcp_packet(generate::HTTPS_PORT, 17, 0x18, &hello[15..40]),
        generate::tcp_packet(generate::HTTPS_PORT, 42, 0x18, &hello[40..]),
    ];
    assert_segmented_client_hello_flushed(split_strategy(), segments, 0, None);
}

#[test]
fn duplicate_segmented_client_hello_is_not_buffered_twice() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let parts = generate::tcp_segments(&hello, generate::HTTPS_PORT, 2, 25);
    let mut segments = vec![parts[0].clone(), parts[0].clone()];
    segments.extend(parts[1..].iter().cloned());
    let strategy = split_strategy();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    let released = drain_release(&mut pipeline);
    let wire: Vec<u8> = released
        .iter()
        .flat_map(|packet| packet_tcp_payload(packet).to_vec())
        .collect();
    assert_eq!(
        wire, hello,
        "the retransmission is dropped, bytes appear once"
    );
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_HELD),
        3,
        "three unique segments"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
}

#[test]
fn truncated_segmented_client_hello_is_counted_and_unchanged() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = generate::tcp_segments(&hello[..hello.len() - 1], generate::HTTPS_PORT, 2, 25);
    assert_abandoned_segmented_client_hello(segments);
}

#[test]
fn abandoned_reassembly_ttl_is_counted_once_without_packet_fail_open() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 12, 0x18, &hello[..25]);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    pipeline.run_next().unwrap();
    pipeline.prune_pending_handshakes();
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);
    clock.advance(Duration::from_secs(120));
    pipeline.prune_pending_handshakes();
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
    pipeline.prune_pending_handshakes();
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
}

#[test]
fn periodic_prune_runs_on_bounded_cadence_and_counts_abandonment_once() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 12, 0x18, &hello[..25]);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    pipeline.run_next().unwrap();

    // The periodic pass has its own cadence instant, independent of the
    // per-packet reap gate: the first call is due, then the gate holds until
    // the interval elapses.
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);
    assert!(!pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    clock.advance(Duration::from_millis(999));
    assert!(!pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    clock.advance(Duration::from_millis(1));
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);

    // The first pass that reaches the flow TTL abandons the reassembly once.
    clock.advance(Duration::from_secs(119));
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);

    // A repeated pass at the same instant, and later passes, must not count
    // the same abandoned reassembly again.
    assert!(!pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
    clock.advance(Duration::from_secs(1));
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
}

#[test]
fn cadence_prune_keeps_stale_http_pin_for_flow_reuse() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 1_000, 0x02, b"");
    let first = generate::http_get(generate::ALLOWED_HOST, 1_001);
    let second_syn = generate::tcp_packet(generate::HTTP_PORT, 5_000, 0x02, b"");
    let second = generate::http_get(generate::ALLOWED_HOST, 5_001);
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, first, second_syn, second]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));

    // The HTTP pin is older than flow_ttl, but a periodic pass must not steal
    // it from reset_reused_flow: losing it would lose pipeline.flow_reuse.
    clock.advance(Duration::from_secs(200));
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
}

#[test]
fn periodic_prune_after_idle_applies_on_next_call_with_fresh_clock() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 12, 0x18, &hello[..25]);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    pipeline.run_next().unwrap();

    // Simulate a packet thread blocked in recv: the clock moves on but no
    // maintenance call happens while idle, so nothing is reaped retroactively.
    clock.advance(Duration::from_secs(120));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);

    // The next loop iteration calls the pass with the fresh clock instant.
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::from_secs(1)));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);

    // Shutdown must account every remaining reassembly exactly once.
    pipeline.shutdown();
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
}

#[test]
fn periodic_segmented_prune_is_not_starved_by_the_per_packet_reap_gate() {
    // Reproduces the production loop order: maintenance runs at the start of
    // an iteration, immediately after the packet that just returned, and only
    // recv advances the clock between iterations. Packets arrive at least one
    // cadence apart, so every packet refreshes the per-packet reap instant.
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let first = generate::tcp_packet(generate::HTTPS_PORT, 12, 0x18, &hello[..25]);
    let mut inbound = generate::tcp_packet(generate::HTTPS_PORT, 9, 0x18, b"server reply");
    inbound.addr = PacketAddr::inbound();
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut packets = vec![syn, first];
    packets.extend(std::iter::repeat_n(inbound, 8));
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            flow_ttl: Duration::from_secs(10),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("syn");
    pipeline.run_next().expect("first ClientHello fragment");

    let cadence = Duration::from_secs(1);
    let mut ran = false;
    for _ in 0..8 {
        // Start of the next loop iteration, at the same instant as the packet
        // that just returned; recv blocks until the next packet arrives.
        ran |= pipeline.prune_pending_handshakes_if_due(cadence);
        clock.advance(Duration::from_secs(2));
        assert!(matches!(
            pipeline.run_next().expect("inbound packet"),
            PipelineStep::Forwarded(_)
        ));
    }

    assert!(
        ran,
        "the periodic pass must run even though every packet refreshed the per-packet reap gate"
    );
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_ABANDONED),
        1,
        "the abandoned segmented ClientHello is accounted once the flow TTL elapses"
    );

    // A later cadence pass must not count the same abandonment again.
    clock.advance(Duration::from_secs(2));
    assert!(pipeline.prune_pending_handshakes_if_due(cadence));
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 1);
}

#[test]
fn capacity_pressure_keeps_a_stale_http_pin_for_flow_reuse() {
    let http_syn = generate::tcp_packet(generate::HTTP_PORT, 1_000, 0x02, b"");
    let http_pinned = generate::http_get(generate::ALLOWED_HOST, 1_001);
    let tls_syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 2_000, 0x02, b""),
        51_516,
    );
    let tls_hello = with_source_port(
        generate::tls_client_hello(generate::ALLOWED_HOST, 2_001),
        51_516,
    );
    let mut inbound = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 3_000, 0x18, b"reply"),
        51_700,
    );
    inbound.addr = PacketAddr::inbound();
    let new_tls_syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 4_000, 0x02, b""),
        51_517,
    );
    let new_tls_hello = with_source_port(
        generate::tls_client_hello(generate::ALLOWED_HOST, 4_001),
        51_517,
    );
    let http_reuse_syn = generate::tcp_packet(generate::HTTP_PORT, 5_000, 0x02, b"");
    let http_reuse = generate::http_get(generate::ALLOWED_HOST, 5_001);
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_capacity: 2,
            flow_ttl: Duration::from_secs(30),
            ..config()
        },
        FakePacketSource::new([
            http_syn,
            http_pinned,
            tls_syn,
            tls_hello,
            inbound,
            new_tls_syn,
            new_tls_hello,
            http_reuse_syn,
            http_reuse,
        ]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    for _ in 0..4 {
        pipeline.run_next().expect("fill both pins");
    }

    // A packet just inside the cadence keeps the per-packet reap gate fresh
    // while both pins become stale.
    clock.advance(Duration::from_millis(29_500));
    assert!(matches!(
        pipeline.run_next().expect("inbound packet"),
        PipelineStep::Forwarded(_)
    ));
    clock.advance(Duration::from_millis(700));

    // The new TLS flow finds the pin map full. Capacity pressure may free the
    // stale observed pin, but it must not steal the stale HTTP pin: only a
    // full sweep after the observed-only sweep would do that.
    assert!(matches!(
        pipeline.run_next().expect("new TLS syn"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("new TLS ClientHello"),
        PipelineStep::Injected(_)
    ));

    assert!(matches!(
        pipeline.run_next().expect("reused HTTP syn"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("reused HTTP request"),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        metrics.counter(METRIC_FLOW_REUSE),
        1,
        "the stale HTTP pin must survive capacity pressure for reset_reused_flow"
    );
}

#[test]
fn new_isn_abandons_old_reassembly_once_and_allows_new_flow() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let old_syn = generate::tcp_packet(generate::HTTPS_PORT, 1_000, 0x02, b"");
    let old_first = generate::tcp_packet(generate::HTTPS_PORT, 1_001, 0x18, &hello[..25]);
    let new_syn = generate::tcp_packet(generate::HTTPS_PORT, 5_000, 0x02, b"");
    let new_hello = generate::tls_client_hello(generate::ALLOWED_HOST, 5_001);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([old_syn, old_first, new_syn.clone(), new_hello, new_syn]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    // The old first flight is held, then the new SYN flushes it in capture
    // order and starts a fresh flow.
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    let mut injected = 0;
    loop {
        match pipeline.run_next().unwrap() {
            PipelineStep::Shutdown => break,
            PipelineStep::Injected(_) => injected += 1,
            _ => {}
        }
    }
    assert_eq!(injected, 1, "the new ClientHello is split once");
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        0,
        "a normal flow reuse flushes without fail-open accounting"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_ABANDONED), 0);
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn segmented_client_hello_with_trailing_record_releases_the_tail_unchanged() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let record_len = hello.len();
    let tail = [0x17_u8, 0x03, 0x03, 0x00, 0x00];
    let mut payload = hello;
    payload.extend_from_slice(&tail);
    // Последний сегмент завершает запись и несёт early data в том же пакете.
    let cuts = tls_segments_with_cuts(&payload, &[25, record_len - 1]);
    let segments = vec![
        with_tcp_flags(cuts[0].clone(), 0x10),
        with_tcp_flags(cuts[1].clone(), 0x10),
        with_tcp_flags(cuts[2].clone(), 0x18),
    ];
    let strategy = split_strategy();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn.clone()];
    packets.extend(segments.clone());
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    let released = drain_release(&mut pipeline);
    assert_eq!(released.len(), 3, "two split pieces plus the tail");
    let wire: Vec<u8> = released
        .iter()
        .flat_map(|packet| packet_tcp_payload(packet).to_vec())
        .collect();
    assert_eq!(wire, payload, "no captured byte is lost or duplicated");
    assert_eq!(
        packet_tcp_payload(&released[0]).len(),
        5,
        "split inside the record"
    );
    assert_eq!(
        packet_tcp_payload(&released[2]),
        &tail,
        "the tail is byte-identical"
    );
    let tail_view = PacketView::parse(&released[2].bytes, &released[2].addr).unwrap();
    assert_eq!(
        tail_view.tcp().unwrap().header.seq,
        2 + u32::try_from(record_len).expect("record length fits"),
        "the tail starts right after the first record"
    );
    let last_record_piece = PacketView::parse(&released[1].bytes, &released[1].addr).unwrap();
    assert_eq!(
        last_record_piece.tcp().unwrap().header.flags & TCP_FLAG_PSH,
        0,
        "the record piece loses PSH when a tail follows"
    );
    assert_ne!(
        tail_view.tcp().unwrap().header.flags & TCP_FLAG_PSH,
        0,
        "PSH stays only on the tail, the last emitted piece"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_RELEASED), 3);
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        u64::try_from(tail.len()).expect("tail length fits"),
        "the released tail is counted once by its length"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn released_tail_bytes_stay_zero_without_a_tail() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let cuts = tls_segments_with_cuts(&hello, &[hello.len() / 2]);
    let segments = vec![
        with_tcp_flags(cuts[0].clone(), 0x10),
        with_tcp_flags(cuts[1].clone(), 0x18),
    ];
    let strategy = split_strategy();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn.clone()];
    packets.extend(segments.clone());
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    let released = drain_release(&mut pipeline);
    assert_eq!(released.len(), 2, "the record is split into two pieces");
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        0,
        "a reassembly without a tail must not count tail bytes"
    );
}

#[test]
fn rejected_over_cap_plan_does_not_count_tail_bytes() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let record_len = hello.len();
    let mut tail = vec![0x17_u8, 0x03, 0x03];
    tail.extend_from_slice(&1_100_u16.to_be_bytes());
    tail.resize(5 + 1_100, 0x5a);
    let cut = record_len - 10;
    let mut second = hello[cut..].to_vec();
    second.extend_from_slice(&tail);
    let segments = vec![
        with_tcp_flags(
            generate::tcp_packet(generate::HTTPS_PORT, 2, 0x10, &hello[..cut]),
            0x10,
        ),
        with_tcp_flags(
            generate::tcp_packet(
                generate::HTTPS_PORT,
                2 + u32::try_from(cut).expect("cut fits"),
                0x18,
                &second,
            ),
            0x18,
        ),
    ];
    let strategy = split_strategy();
    // MSS 16 from the server SYN-ACK makes the record and the long tail exceed
    // MAX_PLAN_OUTPUTS in the MSS step.
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let syn_ack = server_syn_ack(16);
    let mut packets = vec![syn, syn_ack];
    packets.extend(segments);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert!(matches!(
        pipeline.run_next().expect("SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("SYN-ACK is forwarded"),
        PipelineStep::Forwarded(_)
    ));
    while pipeline.run_next().expect("the rejected plan fails open") != PipelineStep::Shutdown {}
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN_SEGMENTATION),
        1,
        "the over-cap plan is rejected by the MSS step"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        0,
        "a rejected plan releases no tail, so nothing is counted"
    );
}

#[test]
fn accepted_tail_bytes_are_counted_once_across_a_delivery_retry() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let record_len = hello.len();
    let tail = [0x17_u8, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let cut = record_len - 12;
    let mut second = hello[cut..].to_vec();
    second.extend_from_slice(&tail);
    let segments = vec![
        with_tcp_flags(
            generate::tcp_packet(generate::HTTPS_PORT, 2, 0x10, &hello[..cut]),
            0x10,
        ),
        with_tcp_flags(
            generate::tcp_packet(
                generate::HTTPS_PORT,
                2 + u32::try_from(cut).expect("cut fits"),
                0x18,
                &second,
            ),
            0x18,
        ),
    ];
    let strategy = split_strategy();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn.clone()];
    packets.extend(segments.clone());
    let metrics = FakeMetrics::new();
    // SYN and the first piece succeed, the second piece fails once.
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::failing_after(2),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    let expected_tail = u64::try_from(tail.len()).expect("tail length fits");
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        expected_tail,
        "the accepted plan counts the released tail once"
    );

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline
            .run_next()
            .expect_err("the second piece send fails"),
        PipelineError::Sink { .. }
    ));
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        expected_tail,
        "a failed delivery does not recount the tail"
    );

    // The failed piece is retried, then the tail is delivered.
    assert!(matches!(
        pipeline.run_next().expect("the failed piece is retried"),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("the tail is delivered"),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_TAIL_BYTES),
        expected_tail,
        "the retry of the same plan does not increment the counter again"
    );
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Shutdown);
}

#[test]
fn fake_strategy_is_released_for_a_segmented_client_hello() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let cuts = tls_segments_with_cuts(&hello, &[hello.len() / 2]);
    // Реальный захват: PSH стоит только на последнем сегменте.
    let segments = vec![
        with_tcp_flags(cuts[0].clone(), 0x10),
        with_tcp_flags(cuts[1].clone(), 0x18),
    ];
    let strategy = Strategy::fake_tls_full(
        StrategyId::new("fake"),
        DomainName::parse("decoy.example").expect("valid fake domain"),
        3,
        2,
        0,
        24,
    )
    .expect("valid fake TLS profile");
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn.clone()];
    packets.extend(segments.clone());
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    let released = drain_release(&mut pipeline);
    let wire: Vec<u8> = released
        .iter()
        .flat_map(|packet| packet_tcp_payload(packet).to_vec())
        .collect();
    assert_eq!(
        wire, hello,
        "the real ClientHello is released byte for byte"
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 5, "two fakes, then two split outputs");
    assert!(!sent[0].addr.impostor, "the SYN is forwarded first");
    for fake in &sent[1..3] {
        assert!(fake.addr.impostor, "the fakes are impostor packets");
        adpi_packet::client_hello_info(packet_tcp_payload(fake))
            .expect("every fake is a ClientHello");
    }
    assert!(
        sent[3..].iter().all(|packet| !packet.addr.impostor),
        "the real outputs follow the fakes"
    );
    let first_piece = PacketView::parse(&released[0].bytes, &released[0].addr).unwrap();
    let final_piece = PacketView::parse(&released[1].bytes, &released[1].addr).unwrap();
    assert_eq!(
        first_piece.tcp().unwrap().header.flags & TCP_FLAG_PSH,
        0,
        "the first piece copies the first captured segment, not the synthetic packet"
    );
    assert_ne!(
        final_piece.tcp().unwrap().header.flags & TCP_FLAG_PSH,
        0,
        "PSH stays on the final piece"
    );
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED),
        0,
        "the fake profile no longer falls back to direct on reassembly"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

fn tcp_window(packet: &PacketRecord) -> u16 {
    let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
    let start = usize::from(view.ipv4().header_len);
    u16::from_be_bytes([packet.bytes[start + 14], packet.bytes[start + 15]])
}

#[test]
fn fake_release_rebuilds_pieces_from_their_captured_segments() {
    const OPTIONS: [[u8; 8]; 2] = [[1, 1, 1, 1, 1, 1, 1, 1], [1, 1, 1, 1, 1, 1, 1, 2]];
    let hello = generate::tls_client_hello_payload("example.com");
    let split_at = 40_usize;
    let cut = 24_usize;
    assert!(
        cut < 5 + split_at && 5 + split_at < hello.len(),
        "the split boundary must land in the second captured segment"
    );
    let first = tune_tcp(
        tcp_packet_with_options(generate::HTTPS_PORT, 2, 0x10, &hello[..cut], &OPTIONS[0]),
        1_000,
        100,
    );
    let second = tune_tcp(
        tcp_packet_with_options(
            generate::HTTPS_PORT,
            2 + u32::try_from(cut).expect("cut fits"),
            0x18,
            &hello[cut..],
            &OPTIONS[1],
        ),
        1_001,
        101,
    );
    let strategy = Strategy::fake_tls_full(
        StrategyId::new("fake"),
        DomainName::parse("decoy.example").expect("valid fake domain"),
        3,
        1,
        0,
        split_at,
    )
    .expect("valid fake TLS profile");
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn.clone(), first.clone(), second.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("fake"));

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    let released = drain_release(&mut pipeline);
    assert_eq!(released.len(), 2, "fake split emits two real pieces");
    let wire: Vec<u8> = released
        .iter()
        .flat_map(|packet| packet_tcp_payload(packet).to_vec())
        .collect();
    assert_eq!(
        wire, hello,
        "the real ClientHello is released byte for byte"
    );

    // Первый кусок начинается в первом сегменте: его ACK, window, flags и options.
    let first_view = PacketView::parse(&released[0].bytes, &released[0].addr).unwrap();
    let first_tcp = first_view.tcp().unwrap();
    let (ack, window, flags, _, _) = segment_fields(&first);
    assert_eq!(
        first_tcp.header.ack, ack,
        "ACK comes from the first segment"
    );
    assert_eq!(usize::from(tcp_window(&released[0])), window, "window too");
    assert_eq!(
        usize::from(first_tcp.header.header_len),
        20 + OPTIONS[0].len(),
        "options stay on the first emitted piece"
    );
    assert_eq!(
        first_tcp.header.flags,
        flags & !TCP_FLAG_PSH,
        "flags come from the first segment with PSH only on the final piece"
    );
    // Второй кусок начинается во втором сегменте: его ACK, window и flags, без options.
    let second_view = PacketView::parse(&released[1].bytes, &released[1].addr).unwrap();
    let second_tcp = second_view.tcp().unwrap();
    let (ack, window, flags, _, _) = segment_fields(&second);
    assert_eq!(
        second_tcp.header.ack, ack,
        "ACK comes from the second segment"
    );
    assert_eq!(usize::from(tcp_window(&released[1])), window, "window too");
    assert_eq!(
        usize::from(second_tcp.header.header_len),
        20,
        "options are stripped from later pieces"
    );
    assert_eq!(
        second_tcp.header.flags, flags,
        "the final piece keeps the captured flags"
    );
    for packet in &released {
        assert_packet_checksums(packet);
    }
}

#[test]
fn decoy_failure_keeps_the_real_piece_and_drops_unsent_copies() {
    for failed_copy in 0..3_usize {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let cuts = tls_segments_with_cuts(&hello, &[hello.len() / 2]);
        let segments = vec![
            with_tcp_flags(cuts[0].clone(), 0x10),
            with_tcp_flags(cuts[1].clone(), 0x18),
        ];
        let repeats = 3_u8;
        let strategy = Strategy::fake_tls_full(
            StrategyId::new("fake"),
            DomainName::parse("decoy.example").expect("valid fake domain"),
            3,
            repeats,
            0,
            0,
        )
        .expect("valid fake TLS profile");
        let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
        let mut packets = vec![syn.clone()];
        packets.extend(segments.clone());
        // One successful SYN send, then the selected decoy copy fails.
        let sink = FakePacketSink::failing_after(1 + failed_copy);
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![strategy.clone()].into(),
                ..PipelineConfig::default()
            },
            FakePacketSource::new(packets),
            sink,
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(TestController::apply("fake"));

        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn));
        for _ in &segments {
            assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
        }

        let error = pipeline
            .run_next()
            .expect_err("the selected decoy copy fails");
        assert!(matches!(error, PipelineError::Sink { .. }));
        assert_eq!(pipeline.sink().error_count(), 1);
        assert_eq!(
            pipeline.sink().len(),
            1 + failed_copy,
            "only the copies before the failure were sent"
        );

        // Реальный кусок остаётся в голове FIFO и доставляется ровно один раз.
        let step = pipeline
            .run_next()
            .expect("the real piece is retried after the decoy failure");
        match step {
            PipelineStep::Injected(plan) => {
                assert_eq!(plan.outputs.len(), 1, "one real piece per FIFO call");
                assert_eq!(
                    packet_tcp_payload(&PacketRecord::new(
                        plan.outputs[0].bytes.clone(),
                        plan.outputs[0].address,
                    )),
                    hello,
                    "the retried piece is the whole ClientHello"
                );
            }
            other => panic!("expected the real piece, got {other:?}"),
        }

        let sent = pipeline.sink().sent();
        assert_eq!(
            sent.len(),
            2 + failed_copy,
            "the SYN, the copies before the failure and the real piece"
        );
        assert_eq!(
            sent.iter().filter(|packet| packet.addr.impostor).count(),
            failed_copy,
            "already-sent decoys are not re-sent and unsent copies are dropped"
        );
        assert!(
            !sent.last().expect("non-empty sink").addr.impostor,
            "the real piece follows the decoys"
        );
        assert_eq!(
            metrics.counter(METRIC_REASSEMBLY_RELEASED),
            1,
            "only the delivered real piece is counted as released"
        );
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Shutdown);
    }
}

fn with_tcp_flags(mut packet: PacketRecord, flags: u8) -> PacketRecord {
    let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
    let start = usize::from(view.ipv4().header_len);
    packet.bytes_mut()[start + 13] = flags;
    adpi_packet::fix_tcp_checksum(packet.bytes_mut()).unwrap();
    packet
}

fn tune_tcp(mut packet: PacketRecord, ack: u32, window: u16) -> PacketRecord {
    let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
    let start = usize::from(view.ipv4().header_len);
    packet.bytes_mut()[start + 8..start + 12].copy_from_slice(&ack.to_be_bytes());
    packet.bytes_mut()[start + 14..start + 16].copy_from_slice(&window.to_be_bytes());
    adpi_packet::fix_ipv4_checksum(packet.bytes_mut()).unwrap();
    adpi_packet::fix_tcp_checksum(packet.bytes_mut()).unwrap();
    packet
}

fn segment_fields(packet: &PacketRecord) -> (u32, usize, u8, u8, usize) {
    let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
    let tcp = view.tcp().unwrap();
    let start = usize::from(view.ipv4().header_len);
    let window = u16::from_be_bytes([packet.bytes[start + 14], packet.bytes[start + 15]]);
    (
        tcp.header.ack,
        usize::from(window),
        tcp.header.flags,
        tcp.header.header_len,
        start,
    )
}

#[test]
fn released_pieces_copy_ack_window_flags_and_options_per_captured_segment() {
    const OPTIONS: [[u8; 8]; 3] = [
        [1, 1, 1, 1, 1, 1, 1, 1],
        [1, 1, 1, 1, 1, 1, 1, 2],
        [1, 1, 1, 1, 1, 1, 2, 2],
    ];
    let hello = generate::tls_client_hello_payload("example.com");
    assert!(hello.len() > 48);
    let info = adpi_packet::client_hello_info(&hello).unwrap();
    let split_at = info.host_name_offset + 2;
    let cuts = [0usize, 24, 48, hello.len()];
    let mut segments = Vec::new();
    for index in 0..3 {
        let packet = tcp_packet_with_options(
            generate::HTTPS_PORT,
            2 + cuts[index] as u32,
            0x18,
            &hello[cuts[index]..cuts[index + 1]],
            &OPTIONS[index],
        );
        segments.push(tune_tcp(packet, 1_000 + index as u32, (100 + index) as u16));
    }
    let strategy = Strategy::tcp_split(StrategyId::new("split"), split_at).unwrap();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn, server_syn_ack(24)];
    packets.extend(segments.iter().cloned());
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("SYN-ACK");
    let released = drain_release(&mut pipeline);
    let mut wire = Vec::new();
    for (index, packet) in released.iter().enumerate() {
        let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
        let tcp = view.tcp().unwrap();
        let offset = usize::try_from(tcp.header.seq.wrapping_sub(2)).unwrap();
        let source = match offset {
            0..24 => 0,
            24..48 => 1,
            _ => 2,
        };
        let (ack, window, flags, header_len, _source_start) = segment_fields(&segments[source]);
        assert_eq!(tcp.header.ack, ack, "ACK comes from piece {index} source");
        let start = usize::from(view.ipv4().header_len);
        assert_eq!(
            u16::from_be_bytes([packet.bytes[start + 14], packet.bytes[start + 15]]),
            window as u16,
            "window too"
        );
        assert_eq!(
            tcp.header.flags & !TCP_FLAG_PSH,
            flags & !TCP_FLAG_PSH,
            "flags come from piece {index} source"
        );
        if index == 0 {
            assert_eq!(
                usize::from(tcp.header.header_len),
                20 + OPTIONS[0].len(),
                "only the first released piece keeps options"
            );
        } else {
            assert_eq!(
                usize::from(tcp.header.header_len),
                20,
                "options are stripped"
            );
        }
        let _ = header_len;
        assert_packet_checksums(packet);
        wire.extend_from_slice(packet_tcp_payload(packet));
    }
    assert_eq!(wire, hello);
    assert_ne!(
        released.last().unwrap().bytes[33] & TCP_FLAG_PSH,
        0,
        "PSH is only on the final piece"
    );
    for packet in &released[..released.len() - 1] {
        assert_eq!(packet.bytes[33] & TCP_FLAG_PSH, 0);
    }
    assert!(
        (info.host_name_offset..info.host_name_offset + info.host_name_len).contains(&split_at),
        "the split lies inside the SNI name"
    );
}

#[test]
fn held_release_with_disorder_keeps_options_on_the_first_emitted_piece() {
    const FIRST: [u8; 8] = [1, 1, 1, 1, 1, 1, 1, 1];
    const SECOND: [u8; 8] = [1, 1, 1, 1, 1, 1, 2, 2];
    let hello = generate::tls_client_hello_payload("example.com");
    assert!(hello.len() > 44);
    let split_at = 30;
    let first = tcp_packet_with_options(generate::HTTPS_PORT, 2, 0x18, &hello[..24], &FIRST);
    let second = tcp_packet_with_options(generate::HTTPS_PORT, 26, 0x18, &hello[24..], &SECOND);
    let profile = TlsRecordSplitProfile::new(split_at)
        .unwrap()
        .with_desync(true, 0)
        .unwrap();
    let strategy = Strategy::new(
        StrategyId::new("disorder"),
        StrategyProfile::TlsRecordSplit(profile),
    );
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first, second]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().expect("SYN");
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    let released = drain_release(&mut pipeline);
    assert_eq!(released.len(), 2, "one numeric split yields two pieces");

    let view = PacketView::parse(&released[0].bytes, &released[0].addr).unwrap();
    let first_tcp = view.tcp().unwrap();
    assert_eq!(
        usize::from(first_tcp.header.header_len),
        20 + SECOND.len(),
        "the first emitted piece is the tail and keeps its options"
    );
    assert_ne!(
        first_tcp.header.flags & TCP_FLAG_PSH,
        0,
        "PSH stays on the last logical piece"
    );
    assert!(
        first_tcp.header.seq.wrapping_sub(2) > 0,
        "disorder emits the tail before the head"
    );

    let second_view = PacketView::parse(&released[1].bytes, &released[1].addr).unwrap();
    assert_eq!(
        usize::from(second_view.tcp().unwrap().header.header_len),
        20,
        "the second emitted piece carries no options"
    );
    assert!(
        second_view.tcp().unwrap().header.seq < first_tcp.header.seq,
        "the head is emitted after the tail"
    );

    let mut ordered = released.clone();
    ordered.sort_by_key(|packet| {
        PacketView::parse(&packet.bytes, &packet.addr)
            .unwrap()
            .tcp()
            .unwrap()
            .header
            .seq
    });
    let mut wire = Vec::new();
    for packet in &ordered {
        wire.extend_from_slice(packet_tcp_payload(packet));
        assert_packet_checksums(packet);
    }
    assert_eq!(wire, hello);
}

#[test]
fn two_and_sixteen_segments_are_released_in_mss_chunks() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    for cuts in [vec![hello.len() / 2], (1..16).collect::<Vec<_>>()] {
        let segments = tls_segments_with_cuts(&hello, &cuts);
        assert_eq!(segments.len(), cuts.len() + 1);
        let strategy = Strategy::tcp_split(StrategyId::new("split"), 30).unwrap();
        let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
        let mut packets = vec![syn, server_syn_ack(64)];
        packets.extend(segments.iter().cloned());
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![strategy.clone()].into(),
                ..PipelineConfig::default()
            },
            FakePacketSource::new(packets),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(TestController::apply(strategy.id.as_str()));

        pipeline.run_next().expect("SYN");
        pipeline.run_next().expect("SYN-ACK");
        let released = drain_release(&mut pipeline);
        let mut wire = Vec::new();
        for packet in &released {
            let payload = packet_tcp_payload(packet);
            assert!(!payload.is_empty());
            assert!(payload.len() <= 64, "every piece fits the server MSS");
            wire.extend_from_slice(payload);
        }
        assert_eq!(wire, hello);
        assert_eq!(released.len(), 1 + (hello.len() - 30).div_ceil(64));
        assert_eq!(
            metrics.counter(METRIC_REASSEMBLY_HELD),
            segments.len() as u64
        );
        assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);
    }
}

#[test]
fn hold_timeout_without_new_packets_flushes_in_capture_order() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..25]);
    let second = generate::tcp_packet(generate::HTTPS_PORT, 27, 0x18, &hello[25..50]);
    let third = generate::tcp_packet(generate::HTTPS_PORT, 52, 0x18, b"third");
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first.clone(), second.clone(), third.clone()]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("SYN");
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    // The second packet arrives at 40 ms and is appended, but the deadline
    // stays first_held + 60 ms: a later packet never extends it.
    clock.advance(Duration::from_millis(40));
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    clock.advance(Duration::from_millis(30));

    // At 70 ms the hold is expired. The third packet is a real next packet, so
    // the flush cannot be attributed to source EOF.
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(first.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(third.clone()),
        "the expired flow is Direct and the third packet is not held"
    );
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        0,
        "the hold deadline is a normal direct transition"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_HELD), 2);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_STICKY_DIRECT), 1);
}

#[test]
fn pure_ack_during_hold_is_forwarded_and_hold_continues() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..25]);
    let ack = generate::tcp_packet(generate::HTTPS_PORT, 27, 0x10, b"");
    let second = generate::tcp_packet(generate::HTTPS_PORT, 27, 0x18, &hello[25..50]);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first, ack.clone(), second]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("SYN");
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(ack.clone()),
        "a pure ACK is delivered immediately"
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Held,
        "the data hold is not broken by the ACK"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_HELD), 2);
    assert!(pipeline.sink().sent().contains(&ack));
}

#[test]
fn reset_during_hold_flushes_before_the_control_packet_and_stays_direct() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..25]);
    let reset = generate::tcp_packet(generate::HTTPS_PORT, 27, 0x04, b"");
    let later = generate::tcp_packet(generate::HTTPS_PORT, 60, 0x18, b"later");
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn.clone(), first.clone(), reset.clone(), later.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("SYN");
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(first.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(reset.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(later.clone()),
        "after a flushed hold the flow is direct and not held again"
    );
    assert_eq!(
        pipeline.sink().sent(),
        [syn, first, reset, later].as_slice()
    );
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        0,
        "a reset flush is a normal direct transition"
    );
    assert_eq!(metrics.counter(METRIC_STICKY_DIRECT), 1);
}

fn partial_client_hello(record_len: u16, captured: usize) -> Vec<u8> {
    // Полный 5-байтовый record header и 4-байтовый handshake header; тело
    // усечено до captured, поэтому extract_sni возвращает Truncated.
    let mut payload = vec![0x16, 0x03, 0x01];
    payload.extend_from_slice(&record_len.to_be_bytes());
    payload.push(0x01);
    let handshake_len = record_len - 4;
    payload.extend_from_slice(&[0, (handshake_len >> 8) as u8, handshake_len as u8]);
    payload.resize(captured, 0);
    payload
}

fn large_partial_hello() -> Vec<u8> {
    // Record declares 8100 bytes while only 8000 are captured: valid framing,
    // truncated body, so the flow stays in Incomplete and is held.
    partial_client_hello(8_100, 8_000)
}

#[test]
fn global_held_bytes_cap_evicts_the_oldest_flow_in_capture_order() {
    let partial = large_partial_hello();
    let mut packets = Vec::new();
    let mut oldest = None;
    for index in 0..33u16 {
        let port = 40_000 + index;
        let syn = with_source_port(
            generate::tcp_packet(
                generate::HTTPS_PORT,
                1_000 + u32::from(index) * 10,
                0x02,
                b"",
            ),
            port,
        );
        let data = with_source_port(
            generate::tcp_packet(
                generate::HTTPS_PORT,
                1_001 + u32::from(index) * 10,
                0x18,
                &partial,
            ),
            port,
        );
        if index == 0 {
            oldest = Some(data.clone());
        }
        packets.push(syn);
        packets.push(data);
    }
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    for _ in 0..33 {
        pipeline.run_next().expect("SYN");
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    // The 33rd flow crosses 256 KiB and evicts the oldest one, whose packet is
    // already queued for delivery.
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(oldest.unwrap()),
        "the oldest held flow is flushed first"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_HELD), 33);
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        0,
        "capacity eviction is not a fail-open flush"
    );
}

#[test]
fn a_first_segment_above_the_handshake_cap_is_not_held() {
    let payload = partial_client_hello(10_100, 10_000);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &payload);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("SYN");
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(first),
        "a segment above MAX_HANDSHAKE_BYTES fails open instead of being held"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_HELD), 0);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);
}

#[test]
fn release_sink_error_reports_already_delivered_pieces() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = tls_segments_with_cuts(&hello, &[25, 50]);
    let strategy = Strategy::tcp_split(StrategyId::new("split"), 30).unwrap();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FailAtSink {
            fail_at: 3,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().expect("SYN");
    for _ in 0..3 {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    match pipeline.run_next() {
        Err(PipelineError::Sink { delivery, .. }) => {
            assert_eq!(
                delivery,
                SinkDelivery::Partial(1),
                "one released piece was already delivered"
            );
        }
        other => panic!("expected a sink error, got {other:?}"),
    }
}

#[test]
fn cutoff_applies_after_the_release_completes() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = tls_segments_with_cuts(&hello, &[25, 50]);
    let flow = PacketView::parse(&segments[0].bytes, &segments[0].addr)
        .unwrap()
        .flow_key();
    let application = generate::tcp_packet(
        generate::HTTPS_PORT,
        2 + hello.len() as u32,
        0x18,
        b"application",
    );
    let strategy = Strategy::tcp_split(StrategyId::new("split"), 30).unwrap();
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let mut packets = vec![syn];
    packets.extend(segments);
    packets.push(application.clone());
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            max_data_packets: 2,
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply(strategy.id.as_str()));

    pipeline.run_next().expect("SYN");
    for _ in 0..3 {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    for _ in 0..2 {
        assert!(matches!(
            pipeline.run_next().unwrap(),
            PipelineStep::Injected(_)
        ));
    }
    pipeline.complete_handshake(&flow);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(application),
        "the released flow obeys max_data_packets"
    );
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 1);
}

#[test]
fn fail_open_flush_counts_only_delivered_packets() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..25]);
    let second = generate::tcp_packet(generate::HTTPS_PORT, 27, 0x18, &hello[25..50]);
    // An overlapping segment breaks continuity and turns the hold into a
    // packet-level fail-open flush.
    let overlap = generate::tcp_packet(generate::HTTPS_PORT, 7, 0x18, &hello[5..30]);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![split_strategy()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, first.clone(), second.clone(), overlap.clone()]),
        FailAtSink {
            fail_at: 3,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().expect("SYN");
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Held,
        "the breaking segment starts the fail-open flush"
    );

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(first));
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 1);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
    assert!(pipeline.run_next().is_err(), "second delivery fails");
    assert_eq!(
        metrics.counter(METRIC_REASSEMBLY_FLUSHED),
        1,
        "a failed delivery is not counted as flushed"
    );
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN_FAILED),
        1,
        "the deferred marker counts a failed fallback delivery"
    );
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(second),
        "the failed packet stays at the head of the FIFO and is retried"
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 2);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(overlap),
        "the breaking segment follows the held packets"
    );
}

#[test]
fn replace_config_and_pause_flush_held_packets_in_order() {
    for pause in [false, true] {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let first = generate::tcp_packet(generate::HTTPS_PORT, 2, 0x18, &hello[..25]);
        let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![split_strategy()].into(),
                ..PipelineConfig::default()
            },
            FakePacketSource::new([syn, first.clone()]),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(TestController::apply("split"));

        pipeline.run_next().expect("SYN");
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
        let config = pipeline_config_for_test();
        if pause {
            pipeline.pause();
        } else {
            pipeline.replace_config(config);
        }
        assert_eq!(
            pipeline.run_next().unwrap(),
            PipelineStep::Forwarded(first),
            "the transition flushes the held packet before reading the source"
        );
        assert_eq!(
            metrics.counter(METRIC_REASSEMBLY_FLUSHED),
            0,
            "pause and config replacement are normal transitions"
        );
    }
}

fn pipeline_config_for_test() -> PipelineConfig {
    PipelineConfig {
        strategies: vec![split_strategy()].into(),
        ..PipelineConfig::default()
    }
}
proptest! {
    #[test]
    fn segmented_client_hello_random_boundaries_release_the_original_stream(
        random_cuts in proptest::collection::vec(any::<u16>(), 1..=15),
        random_split in any::<u16>(),
    ) {
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let max_cut = hello.len() - 6;
        let mut cuts: Vec<usize> = random_cuts
            .into_iter()
            .map(|value| 1 + usize::from(value) % (max_cut - 1))
            .filter(|cut| *cut < max_cut)
            .collect();
        if cuts.is_empty() {
            cuts.push(1);
        }
        cuts.sort_unstable();
        cuts.dedup();
        let segments = tls_segments_with_cuts(&hello, &cuts);
        prop_assert!(segments.len() > 1);
        let split_at = 1 + usize::from(random_split) % (hello.len() - 2);
        let syn = generate::tcp_packet(generate::HTTPS_PORT, 1, 0x02, b"");
        let mut packets = vec![syn.clone()];
        packets.extend(segments.clone());
        let strategy = Strategy::tcp_split(StrategyId::new("split"), split_at).unwrap();
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                strategies: vec![strategy.clone()].into(),
                ..PipelineConfig::default()
            },
            FakePacketSource::new(packets),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_controller(TestController::apply(strategy.id.as_str()));

        prop_assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(syn.clone()));
        let mut released = Vec::new();
        let mut forwarded = 0;
        loop {
            match pipeline.run_next().unwrap() {
                PipelineStep::Shutdown => break,
                PipelineStep::Held | PipelineStep::Dropped => {}
                PipelineStep::Forwarded(packet) => {
                    forwarded += 1;
                    released.push(packet);
                }
                PipelineStep::Injected(plan) => {
                    prop_assert_eq!(plan.outputs.len(), 1);
                    released.push(PacketRecord::new(
                        plan.outputs[0].bytes.clone(),
                        plan.outputs[0].address,
                    ));
                }
            }
        }
        let wire: Vec<u8> = released
            .iter()
            .flat_map(|packet| packet_tcp_payload(packet).to_vec())
            .collect();
        prop_assert_eq!(wire, hello);
        prop_assert_eq!(forwarded, 0, "original held segments are never forwarded");
        prop_assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
        prop_assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);
        prop_assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    }
}

/// Controller, который паникует в момент решения и записывает аудит.
#[derive(Default)]
struct PanicDecideRecordingController {
    events: RefCell<Vec<AuditEvent>>,
}

impl Controller for PanicDecideRecordingController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn decide_at(
        &mut self,
        _flow: &FlowKey,
        _domain: Option<&DomainName>,
        _now: Duration,
    ) -> Decision {
        panic!("policy failure")
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }
}

#[test]
fn panicking_policy_is_counted_and_audited() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicDecideRecordingController::default());

    assert_eq!(
        pipeline.run_next().expect("SYN is forwarded"),
        PipelineStep::Forwarded(syn)
    );
    assert_eq!(
        pipeline.run_next().expect("policy panic fails open"),
        PipelineStep::Forwarded(expected)
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
    let events = pipeline.controller().events.borrow();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some(REASON_POLICY_PANIC));
    assert!(events[0].strategy.is_none());
}

/// Sink, который паникует ровно на одном вызове send.
struct PanicAtSink {
    panic_at: usize,
    calls: usize,
    packets: Vec<PacketRecord>,
}

impl PacketSink for PanicAtSink {
    type Error = ();

    fn send(&mut self, packet: &PacketRecord) -> Result<(), Self::Error> {
        self.calls += 1;
        if self.calls == self.panic_at {
            panic!("sink failure");
        }
        self.packets.push(packet.clone());
        Ok(())
    }
}

#[test]
fn panicking_injected_output_falls_back_to_original_once() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let expected = input.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        PanicAtSink {
            panic_at: 2,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline
            .run_next()
            .expect("panic on the first output falls back"),
        PipelineStep::Forwarded(expected.clone())
    );
    assert_eq!(
        pipeline.sink().packets,
        vec![syn, expected],
        "the original is delivered exactly once after the panicking output"
    );
    assert_eq!(metrics.counter(METRIC_SINK_PANICS), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM), 1);
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
}

#[test]
fn panicking_injected_output_reports_partial_delivery() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input]),
        PanicAtSink {
            panic_at: 3,
            calls: 0,
            packets: Vec::new(),
        },
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    pipeline.run_next().unwrap();
    assert!(matches!(
        pipeline.run_next(),
        Err(PipelineError::SinkPanic {
            delivery: SinkDelivery::Partial(1)
        })
    ));
    assert_eq!(pipeline.sink().calls, 3);
    assert_eq!(pipeline.sink().packets.len(), 2);
    assert_eq!(metrics.counter(METRIC_SINK_PANICS), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_SINK), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 1);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
}

#[test]
fn pipeline_error_is_display_and_error() {
    #[derive(Debug)]
    struct TestSinkError;

    impl std::fmt::Display for TestSinkError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("test sink failure")
        }
    }

    impl std::error::Error for TestSinkError {}

    let sink = PipelineError::<std::convert::Infallible, TestSinkError>::Sink {
        error: TestSinkError,
        delivery: SinkDelivery::Partial(1),
    };
    assert!(sink.to_string().contains("test sink failure"));
    assert!(std::error::Error::source(&sink).is_some());

    let panic = PipelineError::<std::convert::Infallible, TestSinkError>::SinkPanic {
        delivery: SinkDelivery::None,
    };
    assert!(panic.to_string().contains("panicked"));
    assert!(std::error::Error::source(&panic).is_none());

    let source = PipelineError::<TestSinkError, TestSinkError>::Source(TestSinkError);
    assert!(std::error::Error::source(&source).is_some());
}

#[test]
fn invalid_pipeline_config_is_sanitized() {
    let sanitized = PipelineConfig {
        flow_capacity: usize::MAX,
        flow_ttl: Duration::ZERO,
        handshake_capacity: usize::MAX,
        ..PipelineConfig::default()
    }
    .sanitized();
    assert_eq!(sanitized.flow_capacity, MAX_FLOW_CAPACITY);
    assert_eq!(sanitized.handshake_capacity, MAX_HANDSHAKE_CAPACITY);
    assert_eq!(sanitized.flow_ttl, MIN_FLOW_TTL);

    let zeros = PipelineConfig {
        flow_capacity: 0,
        handshake_capacity: 0,
        ..PipelineConfig::default()
    }
    .sanitized();
    assert_eq!(
        zeros.flow_capacity, 0,
        "zero stays the documented no-flow mode"
    );
    assert_eq!(
        zeros.handshake_capacity, 0,
        "zero stays the documented no-pin mode"
    );
}

#[test]
fn outcome_bound_is_clamped_to_the_live_ttl() {
    let within = PipelineConfig {
        flow_ttl: Duration::from_secs(30),
        handshake_outcome_timeout: Some(Duration::from_secs(5)),
        ..PipelineConfig::default()
    }
    .sanitized();
    assert_eq!(
        within.handshake_outcome_timeout,
        Some(Duration::from_secs(5)),
        "a bound below the live ttl is kept"
    );

    let above = PipelineConfig {
        flow_ttl: Duration::from_secs(30),
        handshake_outcome_timeout: Some(Duration::from_secs(300)),
        ..PipelineConfig::default()
    }
    .sanitized();
    assert_eq!(
        above.handshake_outcome_timeout,
        Some(Duration::from_secs(30)),
        "the bound may only tighten the pin lifetime"
    );

    let zero = PipelineConfig {
        handshake_outcome_timeout: Some(Duration::ZERO),
        ..PipelineConfig::default()
    }
    .sanitized();
    assert_eq!(
        zero.handshake_outcome_timeout,
        Some(MIN_FLOW_TTL),
        "a zero bound cannot make every handshake instantly stale"
    );
    assert_eq!(
        PipelineConfig::default()
            .sanitized()
            .handshake_outcome_timeout,
        None
    );
}

#[test]
fn zero_flow_ttl_still_classifies() {
    let syn = generate::tcp_packet(generate::HTTP_PORT, 0, 0x02, b"");
    let input = generate::http_get(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: Duration::ZERO,
            ..config()
        },
        FakePacketSource::new([syn, input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(pipeline.run_next().unwrap(), PipelineStep::Injected(_)),
        "a zero flow_ttl must be sanitized instead of expiring every entry"
    );
}

#[test]
fn clock_panic_in_record_success_releases_pin() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(Vec::new()),
        FakePacketSink::new(),
        PanicClock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));
    let flow = FlowKey::new(
        IpAddr::V4(generate::CLIENT_IP.into()),
        IpAddr::V4(generate::SERVER_IP.into()),
        generate::CLIENT_PORT,
        generate::HTTP_PORT,
        Protocol::Tcp,
    );
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();

    pipeline.record_success(
        &flow,
        &domain,
        &StrategyId::new("split"),
        Duration::from_millis(10),
    );

    assert_eq!(metrics.counter(METRIC_CLOCK_ERRORS), 1);
    assert_eq!(pipeline.controller().completes(), 1);
}

#[test]
fn clock_panic_in_record_failure_releases_pin() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(Vec::new()),
        FakePacketSink::new(),
        PanicClock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("split"));
    let flow = FlowKey::new(
        IpAddr::V4(generate::CLIENT_IP.into()),
        IpAddr::V4(generate::SERVER_IP.into()),
        generate::CLIENT_PORT,
        generate::HTTP_PORT,
        Protocol::Tcp,
    );
    let domain = DomainName::parse(generate::ALLOWED_HOST).unwrap();

    pipeline.record_failure(
        &flow,
        &domain,
        &StrategyId::new("split"),
        Duration::from_millis(10),
    );

    assert_eq!(metrics.counter(METRIC_CLOCK_ERRORS), 1);
    assert_eq!(pipeline.controller().completes(), 1);
}

#[test]
fn an_ipv4_rule_decides_a_flow_that_has_no_domain() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let controller =
        TestController::apply("split").ip_apply(Ipv4Addr::from(generate::SERVER_IP), "split");
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert!(
        matches!(pipeline.run_next().unwrap(), PipelineStep::Injected(_)),
        "the CIDR rule must apply without a domain"
    );
    assert_eq!(pipeline.controller().ip_decisions(), 1);
}

#[test]
fn a_resolver_observation_wins_over_an_ipv4_rule() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let mut resolver = InMemoryResolver::new();
    resolver.insert(
        IpAddr::V4(generate::SERVER_IP.into()),
        DomainName::parse(generate::UNKNOWN_HOST).expect("valid domain"),
    );
    let controller = TestController::always(Decision::Direct)
        .ip_apply(Ipv4Addr::from(generate::SERVER_IP), "split");
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        resolver,
    )
    .with_controller(controller);

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone())
    );
    assert_eq!(
        pipeline.controller().ip_decisions(),
        0,
        "the resolver domain must be decided before the IPv4 fallback"
    );
}

#[test]
fn sni_wins_over_an_ipv4_rule() {
    let syn = generate::tcp_packet(443, 0, 0x02, b"");
    let hello = generate::tls_client_hello(generate::UNKNOWN_HOST, 1);
    let controller = TestController::always(Decision::Direct)
        .ip_apply(Ipv4Addr::from(generate::SERVER_IP), "split");
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), hello.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().unwrap();
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(hello.clone())
    );
    assert_eq!(
        pipeline.controller().ip_decisions(),
        0,
        "a present SNI must be decided before the IPv4 fallback"
    );
}

#[test]
fn a_panicking_ip_policy_fails_open_with_full_cleanup() {
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Direct).ip_panic());

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "a panicking IP policy must forward the original packet"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, input]);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
    assert_eq!(
        pipeline.controller().completes(),
        1,
        "the IP panic path must release the flow pin"
    );
    let events = pipeline.controller().events();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.reason.as_deref() == Some(REASON_POLICY_PANIC))
            .count(),
        1,
        "the IP panic path must record a policy_panic decision"
    );
}

#[test]
fn a_mismatched_ip_decision_key_fails_open_without_outcome() {
    let other: Ipv4Addr = "203.0.113.7".parse().expect("IPv4");
    let syn = generate::tcp_packet(80, 0, 0x02, b"");
    let input = generate::tcp_packet(80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn.clone(), input.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Direct).ip_mismatch(other, "split"));

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(syn.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(input.clone()),
        "a decision for another address must forward the original"
    );
    assert_eq!(pipeline.sink().sent(), &[syn, input]);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_KEY_MISMATCH), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(pipeline.controller().ip_decisions(), 1);
    assert_eq!(
        pipeline.controller().completes(),
        1,
        "the mismatched-key path must release the flow pin"
    );
    assert!(
        pipeline.controller().outcomes().is_empty(),
        "no outcome may be recorded with a key that does not match the destination"
    );
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_POLICY_KEY_MISMATCH.to_owned()]
    );
}

/// Builds a SYN-ACK from the server with the given TCP option area.
fn inbound_syn_ack(seq: u32, options: &[u8]) -> PacketRecord {
    let mut packet = tcp_packet_with_options(generate::HTTPS_PORT, seq, 0x12, b"", options);
    packet.bytes_mut()[12..16].copy_from_slice(&generate::SERVER_IP);
    packet.bytes_mut()[16..20].copy_from_slice(&generate::CLIENT_IP);
    packet.bytes_mut()[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    packet.bytes_mut()[22..24].copy_from_slice(&generate::CLIENT_PORT.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet.addr = PacketAddr::inbound();
    packet
}

/// A fake TLS profile whose synthetic ClientHello is longer than 100 bytes.
fn long_fake_tls() -> Strategy {
    let sni = format!("{}.example", "a".repeat(60));
    Strategy::fake_tls_full(
        StrategyId::new("fake"),
        DomainName::parse(&sni).expect("valid fake domain"),
        3,
        1,
        0,
        0,
    )
    .expect("valid fake TLS profile")
}

fn output_payload(output: &adpi_strategies::OutPacket) -> Vec<u8> {
    PacketView::parse(&output.bytes, &output.address)
        .expect("output parses")
        .tcp_payload()
        .expect("output is TCP")
        .to_vec()
}

#[test]
fn plan_outputs_are_segmented_to_the_syn_mss() {
    let strategy = long_fake_tls();
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let hello_payload = PacketView::parse(&hello.bytes, &hello.addr)
        .expect("ClientHello parses")
        .tcp_payload()
        .expect("ClientHello is TCP")
        .to_vec();
    let unfitted =
        strategy.apply(&PacketView::parse(&hello.bytes, &hello.addr).expect("ClientHello parses"));
    let expected_fake: Vec<u8> = unfitted
        .fake_packets
        .iter()
        .flat_map(output_payload)
        .collect();
    assert!(
        expected_fake.len() > 100,
        "the fixture fake must exceed the SYN MSS"
    );

    let syn = tcp_packet_with_options(generate::HTTPS_PORT, 0, 0x02, b"", &[2, 4, 0, 100]);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, server_syn_ack(100), hello]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("fake"));

    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(_)
    ));
    let plan = match pipeline.run_next().expect("ClientHello is transformed") {
        PipelineStep::Injected(plan) => plan,
        other => panic!("expected an injected plan, got {other:?}"),
    };

    assert!(
        plan.fake_packets.len() > 1,
        "a fake above the MSS must be split into several segments"
    );
    let mut fake_payload = Vec::new();
    for fake in &plan.fake_packets {
        assert_eq!(fake.kind, OutPacketKind::Fake);
        assert!(fake.impostor);
        let payload = output_payload(fake);
        assert!(
            payload.len() <= 100,
            "every fake chunk must fit the SYN MSS"
        );
        fake_payload.extend_from_slice(&payload);
    }
    assert_eq!(fake_payload, expected_fake);

    let mut real_payload = Vec::new();
    for output in &plan.outputs {
        let payload = output_payload(output);
        assert!(
            payload.len() <= 100,
            "every real chunk must fit the SYN MSS"
        );
        real_payload.extend_from_slice(&payload);
    }
    assert_eq!(
        real_payload, hello_payload,
        "the real ClientHello still goes out byte for byte"
    );
}

#[test]
fn default_mss_keeps_a_small_fake_whole() {
    let strategy = long_fake_tls();
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([
            generate::tcp_packet(generate::HTTPS_PORT, 0, 0x02, b""),
            hello,
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("fake"));

    pipeline.run_next().expect("SYN");
    let plan = match pipeline.run_next().expect("ClientHello is transformed") {
        PipelineStep::Injected(plan) => plan,
        other => panic!("expected an injected plan, got {other:?}"),
    };
    assert_eq!(
        plan.fake_packets.len(),
        1,
        "the default 1460-byte MSS must leave the shipped-size fake alone"
    );
}

#[test]
fn a_syn_ack_mss_overrides_the_client_value() {
    let strategy = long_fake_tls();
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let syn = tcp_packet_with_options(generate::HTTPS_PORT, 0, 0x02, b"", &[2, 4, 0x05, 0xb4]);
    let syn_ack = inbound_syn_ack(1_000, &[2, 4, 0, 64]);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, syn_ack, hello]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("fake"));

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("SYN-ACK is forwarded");
    let plan = match pipeline.run_next().expect("ClientHello is transformed") {
        PipelineStep::Injected(plan) => plan,
        other => panic!("expected an injected plan, got {other:?}"),
    };
    for fake in &plan.fake_packets {
        assert!(
            output_payload(fake).len() <= 64,
            "the SYN-ACK MSS must bound the client's outbound segments"
        );
    }
}

#[test]
fn a_segmentation_failure_falls_open_with_its_own_reason() {
    let strategy = long_fake_tls();
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let expected = hello.clone();
    // An MSS of 1 turns the ~130-byte fake into more than the 64-packet cap.
    let syn = tcp_packet_with_options(generate::HTTPS_PORT, 0, 0x02, b"", &[2, 4, 0, 1]);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([syn, server_syn_ack(1), hello]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply("fake"));

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("SYN-ACK");
    assert_eq!(
        pipeline.run_next().expect("segmentation fails open"),
        PipelineStep::Forwarded(expected.clone()),
        "the captured packet is delivered unchanged"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_SEGMENTATION), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(
        metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
        1,
        "the delivered fallback is counted as a typed fail-open"
    );
    assert_eq!(
        pipeline.controller().reasons(),
        vec![REASON_TRANSFORM_SEGMENTATION.to_owned()]
    );
}

#[test]
fn passive_observations_feed_detect_counters() {
    // Inbound packets carry the server port as the source and the client's
    // ephemeral port as the destination, so the reversed flow matches the SYN.
    fn inbound(
        client_port: u16,
        server_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> PacketRecord {
        let packet = generate::tcp_packet(server_port, seq, flags, payload);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&server_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    let metrics = FakeMetrics::new();
    let client = 40_000_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 10, 0x02, &[]),
        client,
    );
    let hello_packet = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 11, 0x18, &hello),
        client,
    );
    let synack = inbound(client, generate::HTTPS_PORT, 77, 0x12, &[]);
    let reset = inbound(client, generate::HTTPS_PORT, 78, 0x04, &[]);
    let second_client = 40_001_u16;
    let second_syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 20, 0x02, &[]),
        second_client,
    );
    let second_reset = inbound(second_client, generate::HTTPS_PORT, 21, 0x04, &[]);
    // SYN|ACK|FIN must not count as a handshake reply.
    let fin_ack = inbound(40_002, generate::HTTPS_PORT, 30, 0x13, &[]);
    // A server-hello-looking payload on 8080 must stay unobserved.
    let off_port = inbound(40_003, 8080, 90, 0x18, &[22, 3, 3, 0, 4, 2, 0, 0, 0]);
    let alert = inbound(
        40_004,
        generate::HTTPS_PORT,
        91,
        0x18,
        &[21, 3, 3, 0, 2, 2, 40],
    );

    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([
            syn,
            hello_packet,
            synack,
            reset,
            second_syn,
            second_reset,
            fin_ack,
            off_port,
            alert,
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"));

    for _ in 0..9 {
        let _ = pipeline.run_next().expect("the packet is processed");
    }

    assert_eq!(metrics.counter("detect.syn"), 2);
    assert_eq!(metrics.counter("detect.hello"), 1);
    assert_eq!(
        metrics.counter("detect.syn_ack"),
        1,
        "SYN|ACK|FIN is not a handshake reply"
    );
    assert_eq!(
        metrics.counter("detect.rst_after_hello"),
        1,
        "a reset after a classified ClientHello belongs to the strategy"
    );
    assert_eq!(metrics.counter("detect.connect_reset"), 1);
    assert_eq!(
        metrics.counter("detect.server_hello"),
        0,
        "an 8080 server hello is not observed"
    );
    assert_eq!(metrics.counter("detect.alert"), 1);

    // The ledger itself, not only the global counters: the classified flow is
    // keyed by its rule and destination address.
    let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("valid domain"));
    let endpoint = pipeline
        .health()
        .endpoint(&rule, Ipv4Addr::new(198, 51, 100, 20))
        .expect("classified endpoint");
    assert_eq!(endpoint.hello, 1);
    assert_eq!(endpoint.rst, 1);
    let phase = pipeline
        .health()
        .tcp_phase(Ipv4Addr::new(198, 51, 100, 20), Duration::ZERO)
        .expect("TCP phase");
    assert_eq!(phase.syn_ack, 1);
    assert_eq!(endpoint.ttl.server_ttl, Some(64));
    assert_eq!(endpoint.ttl.injector_ttl, Some(64));
}

#[test]
fn a_reset_after_a_reaped_pin_is_still_attributed_to_the_strategy() {
    let metrics = FakeMetrics::new();
    let clock = FakeClock::new();
    let client = 42_000_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 10, 0x02, &[]),
        client,
    );
    let hello_packet = with_source_port(
        generate::tcp_packet(generate::HTTPS_PORT, 11, 0x18, &hello),
        client,
    );
    let reset = {
        let packet = generate::tcp_packet(42_000, 78, 0x04, &[]);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    };
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            handshake_outcome_timeout: Some(Duration::from_secs(10)),
            ..config()
        },
        FakePacketSource::new([syn, hello_packet, reset]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"));

    let _ = pipeline.run_next().expect("SYN");
    let _ = pipeline.run_next().expect("ClientHello");
    // Pin andrades the TLS timeout at 10 s; 130 s also expires the 120 s hint,
    // so the late reset must rely on the recorded classification.
    clock.advance(Duration::from_secs(130));
    assert!(pipeline.prune_pending_handshakes_if_due(Duration::ZERO));
    let _ = pipeline.run_next().expect("reset");

    assert_eq!(metrics.counter("detect.timeout"), 1);
    let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("valid domain"));
    let endpoint = pipeline
        .health()
        .endpoint(&rule, Ipv4Addr::new(198, 51, 100, 20))
        .expect("endpoint");
    assert_eq!(endpoint.timeout, 1, "the endpoint keeps the pinned outcome");
    assert_eq!(
        metrics.counter("detect.rst_after_hello"),
        1,
        "a reset after a reaped pin still belongs to the classified strategy"
    );
    assert_eq!(metrics.counter("detect.connect_reset"), 0);
}

#[test]
fn a_reset_on_an_established_direct_flow_is_not_a_connect_reset() {
    fn inbound(client_port: u16, server_port: u16, seq: u32, flags: u8) -> PacketRecord {
        let packet = generate::tcp_packet(server_port, seq, flags, &[]);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&server_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
        let source = bytes[12..16].to_vec();
        let destination = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&destination);
        bytes[16..20].copy_from_slice(&source);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    }

    let metrics = FakeMetrics::new();
    let client = 44_000_u16;
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let syn = with_source_port(generate::tcp_packet(80, 10, 0x02, &[]), client);
    let request_packet = with_source_port(generate::tcp_packet(80, 11, 0x18, request), client);
    let reset = inbound(client, 80, 12, 0x04);
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([syn, request_packet, reset]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    for _ in 0..3 {
        let _ = pipeline.run_next().expect("the packet is processed");
    }

    assert_eq!(
        metrics.counter("detect.connect_reset"),
        0,
        "data already flowed, so this is not a connect refusal"
    );
    assert_eq!(metrics.counter("detect.rst_unclassified"), 1);
    let phase = pipeline
        .health()
        .tcp_phase(Ipv4Addr::new(198, 51, 100, 20), Duration::ZERO)
        .expect("phase");
    assert_eq!(phase.connect_reset, 0);
}

// --- P2 VerdictState wiring -------------------------------------------------

/// Controller whose observability hook panics: maintenance must survive it.
struct PanickingPublisher;

impl Controller for PanickingPublisher {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn publish_traffic(&self, _traffic: &adpi_core::traffic::TrafficLedger) {
        panic!("test-only traffic hook panic");
    }
}

#[test]
fn a_panicking_traffic_hook_does_not_abort_the_maintenance_pass() {
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new([outbound_on(generate::HTTPS_PORT, 48_100, 10, 0x02, &[])]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanickingPublisher);
    pipeline.run_next().expect("packet");
    // The hook panics, the maintenance pass must still complete.
    pipeline.prune_pending_handshakes();
}

/// Concrete pipeline type used by the P2 wiring tests.
type VerdictPipeline = Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    InMemoryResolver,
    TestController,
>;

/// Builds a pipeline whose only strategy is the test split and whose
/// controller applies it to the allowed TLS host.
fn verdict_pipeline(
    packets: impl IntoIterator<Item = PacketRecord>,
    clock: FakeClock,
    metrics: FakeMetrics,
) -> VerdictPipeline {
    Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock,
        metrics,
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"))
}

/// Outbound TCP packet on `port` from the documented client port.
fn outbound_on(port: u16, client_port: u16, seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    with_source_port(generate::tcp_packet(port, seq, flags, payload), client_port)
}

/// Inbound TCP packet from the server with an explicit TTL.
fn inbound_on(client_port: u16, seq: u32, flags: u8, payload: &[u8], ttl: u8) -> PacketRecord {
    let packet = generate::tcp_packet(generate::HTTPS_PORT, seq, flags, payload);
    let mut bytes = packet.bytes().to_vec();
    bytes[8] = ttl;
    bytes[12..16].copy_from_slice(&generate::SERVER_IP);
    bytes[16..20].copy_from_slice(&generate::CLIENT_IP);
    bytes[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
    fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
    fix_tcp_checksum(&mut bytes).expect("TCP checksum");
    PacketRecord::new(bytes, PacketAddr::inbound())
}

/// TLS record prefix of the given total length.
fn tls_record(content_type: u8, len: usize) -> Vec<u8> {
    assert!(len >= 5, "a TLS record needs a header");
    let mut payload = vec![0u8; len];
    payload[0] = content_type;
    payload[1] = 3;
    payload[2] = 3;
    let body = u16::try_from(len - 5).expect("record body fits in u16");
    payload[3..5].copy_from_slice(&body.to_be_bytes());
    payload
}

/// Minimal ServerHello record accepted by the bounded observer.
fn server_hello_record() -> Vec<u8> {
    vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]
}

/// Runs the source to shutdown.
fn drain(pipeline: &mut VerdictPipeline) {
    while pipeline.run_next().expect("packet is processed") != PipelineStep::Shutdown {}
}

#[test]
fn a_latched_tls_verdict_reaches_the_controller_as_a_one_hour_ban() {
    let mut packets = Vec::new();
    for (index, client) in [46_700_u16, 46_701].into_iter().enumerate() {
        let offset = u32::try_from(index).expect("test index fits in u32");
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        packets.push(outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]));
        // Сервер в 3 хопах (TTL 61).
        packets.push(inbound_on(client, 70 + offset, 0x12, &[], 61));
        packets.push(outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello));
        // RST в 1 хопе (TTL 63): разница меньше margin 5 -> unknown.
        packets.push(inbound_on(client, 80 + offset, 0x04, &[], 63));
    }
    let metrics = FakeMetrics::new();
    let mut pipeline = verdict_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.rst_origin.unknown"),
        2,
        "each classified RST is counted once by origin"
    );
    let bans = pipeline.controller().bans();
    assert_eq!(
        bans.len(),
        1,
        "the second reset latches the strategy verdict and reports it once"
    );
    let ban = &bans[0];
    assert_eq!(
        ban.rule,
        RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("valid host"))
    );
    assert_eq!(ban.ip, Ipv4Addr::from(generate::SERVER_IP));
    assert_eq!(ban.strategy, StrategyId::new("split"));
    assert_eq!(ban.kind, adpi_core::verdicts::Verdict::TlsFailing);
    assert_eq!(
        ban.until,
        Duration::from_secs(3_600),
        "the ban deadline is one verdict TTL"
    );
}

#[test]
fn a_healthy_flow_reports_no_verdict_ban() {
    let client = 46_800_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            outbound_on(
                generate::HTTPS_PORT,
                client,
                12,
                0x18,
                &tls_record(0x17, 700),
            ),
            // 40 КиБ серверных байт пересекают порог Healthy.
            inbound_on(client, 78, 0x18, &tls_record(0x17, 40 * 1024), 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    assert!(
        pipeline.controller().bans().is_empty(),
        "Healthy is not a ban"
    );
}

#[test]
fn tls13_preconnect_does_not_earn_healthy_or_client_payload() {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let client = 46_000_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            // TLS 1.3 Finished: один маленький record type 23.
            outbound_on(
                generate::HTTPS_PORT,
                client,
                12,
                0x18,
                &tls_record(0x17, 60),
            ),
            outbound_on(generate::HTTPS_PORT, client, 13, 0x11, &[]),
        ],
        clock,
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.client_payload"),
        0,
        "a single Finished record is not client payload"
    );
    assert_eq!(
        metrics.counter("detect.healthy"),
        0,
        "preconnect with zero server bytes is not healthy"
    );
    assert_eq!(metrics.counter("detect.throttled"), 0);
}

#[test]
fn network_change_discards_application_evidence_before_a_late_fin() {
    let metrics = FakeMetrics::new();
    let client = 46_100;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            outbound_on(
                generate::HTTPS_PORT,
                client,
                12,
                0x18,
                &tls_record(0x17, 700),
            ),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 100), 59),
            outbound_on(generate::HTTPS_PORT, client, 13, 0x11, &[]),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    for _ in 0..6 {
        pipeline.run_next().expect("packet before network change");
    }
    assert_eq!(metrics.counter("detect.client_payload"), 1);
    assert_eq!(metrics.counter("detect.healthy"), 0);
    pipeline.cancel_pending_observations();
    pipeline.run_next().expect("late FIN");
    assert_eq!(metrics.counter("detect.healthy"), 0);
}

#[test]
fn network_change_detaches_endpoint_before_a_late_reset() {
    let client = 46_100;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x04, &[], 31),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    for _ in 0..3 {
        pipeline.run_next().expect("packet before network change");
    }
    let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("valid domain"));
    let ip = Ipv4Addr::from(generate::SERVER_IP);
    let before = pipeline
        .health()
        .endpoint(&rule, ip)
        .expect("classified endpoint")
        .clone();
    pipeline.cancel_pending_observations();
    pipeline.run_next().expect("late RST");
    assert_eq!(pipeline.health().endpoint(&rule, ip), Some(&before));
}

#[test]
fn tls13_request_earns_client_payload_and_healthy() {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let client = 46_100_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            // 700-байтный запрос: уже сам по себе client payload.
            outbound_on(
                generate::HTTPS_PORT,
                client,
                12,
                0x18,
                &tls_record(0x17, 700),
            ),
            // 40 КиБ серверных байт пересекают порог Healthy.
            inbound_on(client, 78, 0x18, &tls_record(0x17, 40 * 1024), 59),
            outbound_on(generate::HTTPS_PORT, client, 13, 0x11, &[]),
        ],
        clock,
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(metrics.counter("detect.client_payload"), 1);
    assert_eq!(metrics.counter("detect.healthy"), 1);
    assert_eq!(metrics.counter("detect.throttled"), 0);
}

#[test]
fn outbound_rst_releases_a_pending_tls_pin_without_timeout() {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let client = 46_200_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x04, &[]),
        ],
        clock.clone(),
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(metrics.counter("detect.client_abort"), 1);
    assert_eq!(
        pipeline.controller().completes(),
        1,
        "the abort releases the pin once"
    );

    clock.advance(Duration::from_secs(200));
    pipeline.prune_pending_handshakes();
    assert_eq!(
        metrics.counter("detect.timeout"),
        0,
        "the released pin must not time out later"
    );
    assert_eq!(pipeline.controller().completes(), 1);
}

#[test]
fn unknown_post_hello_resets_feed_tls_failing_not_injected() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [46_300_u16, 46_301].into_iter().enumerate() {
        let offset = u32::try_from(index).expect("test index fits in u32");
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        packets.push(outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]));
        // Сервер в 3 хопах (TTL 61).
        packets.push(inbound_on(client, 70 + offset, 0x12, &[], 61));
        packets.push(outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello));
        // RST в 1 хопе (TTL 63): разница меньше margin 5 -> unknown.
        packets.push(inbound_on(client, 80 + offset, 0x04, &[], 63));
    }
    let mut pipeline = verdict_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.tls_failing"),
        1,
        "two ports with unknown post-hello resets latch TLS failing"
    );
    assert_eq!(
        metrics.counter("detect.injected_reset"),
        0,
        "unknown origin is not a confident injection"
    );
}

#[test]
fn a_reused_four_tuple_does_not_resurrect_old_verdict_evidence() {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let client = 46_400_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            // Новый SYN с другим seq: старое ConnEvidence удаляется движком.
            outbound_on(generate::HTTPS_PORT, client, 50, 0x02, &[]),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 40 * 1024), 59),
        ],
        clock,
        metrics.clone(),
    );
    for _ in 0..4 {
        pipeline.run_next().expect("packet is processed");
    }
    pipeline.prune_pending_handshakes();
    assert_eq!(
        metrics.counter("detect.late_event"),
        0,
        "the old evidence is gone without a late event yet"
    );

    pipeline.run_next().expect("late app bytes");
    pipeline.prune_pending_handshakes();
    assert_eq!(
        metrics.counter("detect.late_event"),
        1,
        "late bytes of the old incarnation are counted, not stored"
    );
    assert_eq!(metrics.counter("detect.healthy"), 0);

    pipeline.prune_pending_handshakes();
    assert_eq!(
        metrics.counter("detect.late_event"),
        1,
        "no new slot was created for the late bytes"
    );
}

#[test]
fn a_retransmitted_finished_record_is_not_client_payload() {
    let metrics = FakeMetrics::new();
    let client = 46_500_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let finished = tls_record(0x17, 60);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            // Один и тот же Finished приходит трижды с тем же seq.
            outbound_on(generate::HTTPS_PORT, client, 12, 0x18, &finished),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x18, &finished),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x18, &finished),
            outbound_on(generate::HTTPS_PORT, client, 13, 0x11, &[]),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.client_payload"),
        0,
        "retransmitted Finished records are one record, not two"
    );
    assert_eq!(metrics.counter("detect.healthy"), 0);
}

#[test]
fn a_retransmitted_request_feeds_throttled_on_two_ports() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [46_700_u16, 46_701].into_iter().enumerate() {
        let offset = u32::try_from(index).expect("test index fits in u32");
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let request = tls_record(0x17, 700);
        packets.push(outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]));
        packets.push(inbound_on(client, 70 + offset, 0x12, &[], 59));
        packets.push(outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello));
        packets.push(inbound_on(
            client,
            77 + offset,
            0x18,
            &server_hello_record(),
            59,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
        // Сервер отдал 2 КиБ — меньше порога Healthy.
        packets.push(inbound_on(
            client,
            78 + offset,
            0x18,
            &tls_record(0x17, 2 * 1024),
            59,
        ));
        // Клиент повторяет тот же запрос дважды: исчерпание ретрансмиссий.
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
    }
    let mut pipeline = verdict_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.throttled"),
        1,
        "a retransmit after a real request on two ports is a throttle verdict"
    );
    assert_eq!(metrics.counter("detect.healthy"), 0);
}

#[test]
fn retransmits_after_a_large_download_are_not_throttling() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [46_900_u16, 46_901].into_iter().enumerate() {
        let offset = u32::try_from(index).expect("test index fits in u32");
        let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
        let request = tls_record(0x17, 700);
        packets.push(outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]));
        packets.push(inbound_on(client, 70 + offset, 0x12, &[], 59));
        packets.push(outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello));
        packets.push(inbound_on(
            client,
            77 + offset,
            0x18,
            &server_hello_record(),
            59,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
        // 40 КиБ уже прошли: повтор запроса не доказывает throttling.
        packets.push(inbound_on(
            client,
            78 + offset,
            0x18,
            &tls_record(0x17, 40 * 1024),
            59,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            12,
            0x18,
            &request,
        ));
    }
    let mut pipeline = verdict_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.healthy"),
        2,
        "both working downloads cross the 32 KiB threshold"
    );
    assert_eq!(
        metrics.counter("detect.throttled"),
        0,
        "a working download is not throttled by retransmissions"
    );
}

#[test]
fn plain_http_flows_do_not_feed_late_events() {
    let metrics = FakeMetrics::new();
    let client = 47_000_u16;
    let request = vec![0x47u8; 200]; // "GET ..." shape, no ClientHello
    let response = vec![0x48u8; 2 * 1024];
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(80, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(80, client, 11, 0x18, &request),
            inbound_on(client, 71, 0x18, &response, 59),
            outbound_on(80, client, 12, 0x11, &[]),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.late_event"),
        0,
        "a flow that was never classified is not a late event"
    );
}
#[test]
fn repeated_local_resets_are_counted_once_per_flow() {
    let metrics = FakeMetrics::new();
    let client = 46_800_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 80, 0x04, &[], 64),
            inbound_on(client, 80, 0x04, &[], 64),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.local_reset"),
        1,
        "the same local reset is one observation"
    );
    assert_eq!(
        metrics.counter("detect.rst_origin.local"),
        1,
        "the origin distribution keeps the same per-flow dedup"
    );
}
#[test]
fn a_local_reset_is_observed_without_a_verdict() {
    let metrics = FakeMetrics::new();
    let client = 46_600_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            // Сервер в 5 хопах.
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            // RST с TTL 64: ноль хопов, локальная инъекция.
            inbound_on(client, 80, 0x04, &[], 64),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.local_reset"),
        1,
        "a local reset is visible in detect.*"
    );
    assert_eq!(metrics.counter("detect.tls_failing"), 0);
    assert_eq!(metrics.counter("detect.injected_reset"), 0);
}

// --- A. ConnEvidence -> TrafficLedger wiring -------------------------------

fn traffic_key(strategy: &str) -> adpi_core::traffic::TrafficKey {
    adpi_core::traffic::TrafficKey {
        rule: RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("host")),
        ip: Ipv4Addr::from(generate::SERVER_IP),
        strategy: StrategyId::new(strategy),
    }
}

/// A full TLS flow: handshake, one server record and one client record.
fn tls_flow_packets(client: u16, server_bytes: usize, client_bytes: usize) -> Vec<PacketRecord> {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut seq = 10;
    let mut packets = vec![
        outbound_on(generate::HTTPS_PORT, client, seq, 0x02, &[]),
        inbound_on(client, 70, 0x12, &[], 59),
    ];
    seq += 1;
    packets.push(outbound_on(generate::HTTPS_PORT, client, seq, 0x18, &hello));
    packets.push(inbound_on(client, 77, 0x18, &server_hello_record(), 59));
    if server_bytes > 0 {
        packets.push(inbound_on(
            client,
            78,
            0x18,
            &tls_record(0x17, server_bytes),
            59,
        ));
    }
    if client_bytes > 0 {
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            seq + 1,
            0x18,
            &tls_record(0x17, client_bytes),
        ));
    }
    packets.push(outbound_on(
        generate::HTTPS_PORT,
        client,
        seq + 2,
        0x11,
        &[],
    ));
    packets.push(inbound_on(client, 79, 0x11, &[], 59));
    packets
}

#[test]
fn post_hello_payload_is_attributed_to_the_flow_strategy() {
    let mut pipeline = verdict_pipeline(
        tls_flow_packets(47_100, 500, 700),
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline
        .traffic()
        .get(&traffic_key("split"))
        .expect("the flow is attributed to its strategy");
    assert_eq!(cell.traffic.server_bytes_after_hello, 500);
    assert_eq!(cell.traffic.server_packets, 1);
    assert_eq!(cell.traffic.client_bytes_after_hello, 700);
    assert_eq!(cell.traffic.client_packets, 1);
    assert_eq!(
        cell.traffic.attribution,
        Some(adpi_core::selection::TrafficAttribution::Attributed)
    );
}

#[test]
fn a_server_hello_only_flow_is_a_measured_zero_in_the_pipeline() {
    let mut pipeline = verdict_pipeline(
        tls_flow_packets(47_101, 0, 0),
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline
        .traffic()
        .get(&traffic_key("split"))
        .expect("a hello without bytes still creates a measured cell");
    assert_eq!(
        cell.traffic.attribution,
        Some(adpi_core::selection::TrafficAttribution::Attributed)
    );
    assert_eq!(cell.traffic.server_bytes_after_hello, 0);
}

#[test]
fn pre_hello_server_bytes_are_not_traffic() {
    let client = 47_102_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            // Server data before the ServerHello record.
            inbound_on(client, 76, 0x18, &tls_record(0x17, 400), 59),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 500), 59),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x11, &[]),
            inbound_on(client, 79, 0x11, &[], 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline.traffic().get(&traffic_key("split")).expect("cell");
    assert_eq!(
        cell.traffic.server_bytes_after_hello, 500,
        "only bytes after the ServerHello record are traffic"
    );
}

#[test]
fn hello_copies_are_not_client_traffic() {
    let client = 47_103_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            // The strategy splits the ClientHello into injected packets.
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            // A retransmission is a copy of the hello, not client traffic.
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x11, &[]),
            inbound_on(client, 79, 0x11, &[], 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline
        .traffic()
        .get(&traffic_key("split"))
        .expect("the ServerHello makes a measured cell");
    assert_eq!(
        cell.traffic.client_bytes_after_hello, 0,
        "ClientHello copies are not traffic"
    );
    assert_eq!(cell.traffic.server_bytes_after_hello, 0);
}

#[test]
fn a_reused_four_tuple_flushes_traffic_under_the_old_strategy() {
    let client = 47_104_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![
                split_strategy(),
                Strategy::tcp_split(StrategyId::new("second"), 5).expect("second profile"),
            ]
            .into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new([
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 100), 59),
            // A new SYN with another ISN reuses the 4-tuple.
            outbound_on(generate::HTTPS_PORT, client, 50, 0x02, &[]),
            inbound_on(client, 80, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 51, 0x18, &hello),
            inbound_on(client, 87, 0x18, &server_hello_record(), 59),
            inbound_on(client, 88, 0x18, &tls_record(0x17, 200), 59),
            outbound_on(generate::HTTPS_PORT, client, 52, 0x11, &[]),
            inbound_on(client, 89, 0x11, &[], 59),
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"));

    // Run the first incarnation up to the reuse SYN.
    for _ in 0..5 {
        pipeline.run_next().expect("packet");
    }
    // The selector switches before the second ClientHello.
    pipeline.controller_mut().decision = Decision::Apply(StrategyId::new("second"));
    drain(&mut pipeline);

    assert_eq!(
        pipeline
            .traffic()
            .get(&traffic_key("split"))
            .expect("old cell")
            .traffic
            .server_bytes_after_hello,
        100,
        "the old flow keeps the strategy it started with"
    );
    assert_eq!(
        pipeline
            .traffic()
            .get(&traffic_key("second"))
            .expect("new cell")
            .traffic
            .server_bytes_after_hello,
        200
    );
}

#[test]
fn a_second_client_hello_after_a_hello_retry_request_is_not_traffic() {
    let client = 47_106_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            // HelloRetryRequest is a ServerHello record: boundary set.
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            // The client answers with a second ClientHello.
            outbound_on(generate::HTTPS_PORT, client, 12, 0x18, &hello),
            outbound_on(
                generate::HTTPS_PORT,
                client,
                13,
                0x18,
                &tls_record(0x17, 700),
            ),
            outbound_on(generate::HTTPS_PORT, client, 14, 0x11, &[]),
            inbound_on(client, 79, 0x11, &[], 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline.traffic().get(&traffic_key("split")).expect("cell");
    assert_eq!(
        cell.traffic.client_bytes_after_hello, 700,
        "neither ClientHello is client traffic"
    );
}

#[test]
fn a_half_closed_flow_keeps_attributing_the_response() {
    let client = 47_108_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            // The client closes its sending direction.
            outbound_on(generate::HTTPS_PORT, client, 12, 0x11, &[]),
            // The server keeps sending the response.
            inbound_on(client, 78, 0x18, &tls_record(0x17, 500), 59),
            inbound_on(client, 79, 0x11, &[], 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let cell = pipeline.traffic().get(&traffic_key("split")).expect("cell");
    assert_eq!(
        cell.traffic.server_bytes_after_hello, 500,
        "a client FIN does not end the server direction"
    );
}

#[test]
fn direct_tls_traffic_is_unclassified_not_late() {
    let client = 47_111_u16;
    let mut pipeline = verdict_pipeline(
        [
            inbound_on(client, 70, 0x12, &[], 59),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 400), 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    let losses = pipeline.traffic().keyless_losses();
    assert_eq!(
        losses.get(&adpi_core::selection::TrafficAttribution::Unclassified),
        Some(&2),
        "unmatched TLS traffic is unclassified, not a late event"
    );
    assert_eq!(
        losses.get(&adpi_core::selection::TrafficAttribution::LateEvent),
        None
    );
}

#[test]
fn a_segmented_client_hello_is_not_a_late_event() {
    let client = 47_110_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello[..10]),
            outbound_on(generate::HTTPS_PORT, client, 21, 0x18, &hello[10..20]),
            outbound_on(generate::HTTPS_PORT, client, 31, 0x18, &hello[20..]),
            outbound_on(generate::HTTPS_PORT, client, 40, 0x11, &[]),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    drain(&mut pipeline);

    assert_eq!(
        pipeline
            .traffic()
            .keyless_losses()
            .get(&adpi_core::selection::TrafficAttribution::LateEvent),
        None,
        "hello tail segments are not late events before the boundary"
    );
}

#[test]
fn bytes_after_the_hello_window_keep_a_reason() {
    let clock = FakeClock::new();
    let client = 47_109_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 100), 59),
            outbound_on(generate::HTTPS_PORT, client, 12, 0x11, &[]),
            inbound_on(client, 79, 0x11, &[], 59),
            // Arrives after the 600 s hello retention: still a reason.
            inbound_on(client, 80, 0x18, &tls_record(0x17, 400), 59),
        ],
        clock.clone(),
        FakeMetrics::new(),
    );
    for _ in 0..7 {
        pipeline.run_next().expect("packet");
    }
    clock.advance(Duration::from_secs(700));
    pipeline.run_next().expect("late packet");

    assert_eq!(
        pipeline
            .traffic()
            .keyless_losses()
            .get(&adpi_core::selection::TrafficAttribution::Unclassified),
        Some(&1),
        "after the hello window the flow is unclassified, never silent"
    );
}

#[test]
fn shutdown_flushes_staged_traffic() {
    let client = 47_107_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 500), 59),
        ],
        FakeClock::new(),
        FakeMetrics::new(),
    );
    for _ in 0..5 {
        pipeline.run_next().expect("packet");
    }
    assert!(
        pipeline.traffic().get(&traffic_key("split")).is_none(),
        "staging is not an aggregate yet"
    );
    pipeline.shutdown();
    let cell = pipeline
        .traffic()
        .get(&traffic_key("split"))
        .expect("shutdown flushes staged bytes");
    assert_eq!(cell.traffic.server_bytes_after_hello, 500);
}

#[test]
fn late_server_bytes_after_a_reuse_are_a_reason_not_a_slot() {
    let metrics = FakeMetrics::new();
    let client = 47_105_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let mut pipeline = verdict_pipeline(
        [
            outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]),
            inbound_on(client, 70, 0x12, &[], 59),
            outbound_on(generate::HTTPS_PORT, client, 11, 0x18, &hello),
            inbound_on(client, 77, 0x18, &server_hello_record(), 59),
            inbound_on(client, 78, 0x18, &tls_record(0x17, 100), 59),
            // The 4-tuple is reused: the old staging is flushed.
            outbound_on(generate::HTTPS_PORT, client, 50, 0x02, &[]),
            // Bytes of the old incarnation arrive after its slot is gone.
            inbound_on(client, 88, 0x18, &tls_record(0x17, 400), 59),
        ],
        FakeClock::new(),
        metrics.clone(),
    );
    drain(&mut pipeline);
    pipeline.prune_pending_handshakes();

    assert_eq!(
        pipeline
            .traffic()
            .keyless_losses()
            .get(&adpi_core::selection::TrafficAttribution::LateEvent),
        Some(&1),
        "late bytes are a reason, never a new cell"
    );
    assert_eq!(
        metrics.counter("detect.late_event"),
        1,
        "the late event is published once"
    );
    assert_eq!(
        pipeline
            .traffic()
            .get(&traffic_key("split"))
            .expect("old cell")
            .traffic
            .server_bytes_after_hello,
        100,
        "the measured bytes of the old flow are preserved"
    );
}

/// The traffic ledger is write-only for decisions: poisoning it with huge,
/// saturated or unattributed values must not change one pipeline step.
#[cfg(debug_assertions)]
mod traffic_property {
    use super::*;

    /// Poisons the traffic ledger between packets with every shape a
    /// projection could misread: huge saturated counters and reasons.
    fn poison_traffic(pipeline: &mut VerdictPipeline) {
        let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("host"));
        let ip = Ipv4Addr::from(generate::SERVER_IP);
        let flow = FlowKey::new(
            IpAddr::V4(Ipv4Addr::from(generate::CLIENT_IP)),
            IpAddr::V4(ip),
            47_399,
            generate::HTTPS_PORT,
            Protocol::Tcp,
        );
        let ledger = pipeline.traffic_mut();
        for reason in [
            adpi_core::selection::TrafficAttribution::NoHello,
            adpi_core::selection::TrafficAttribution::Unclassified,
            adpi_core::selection::TrafficAttribution::Evicted,
            adpi_core::selection::TrafficAttribution::IdleGap,
            adpi_core::selection::TrafficAttribution::Ipv6,
            adpi_core::selection::TrafficAttribution::LateEvent,
        ] {
            ledger.on_loss(reason);
        }
        ledger.on_hello(flow, &rule, ip, &StrategyId::new("split"), Duration::ZERO);
        ledger.on_server_hello(flow, 9, 9, Duration::ZERO);
        ledger.on_server_payload(flow, usize::MAX, Duration::ZERO);
        ledger.on_server_payload(flow, usize::MAX, Duration::ZERO);
        ledger.on_client_payload(flow, &[0x17; 1024], Duration::ZERO);
        ledger.flush();
    }

    /// Runs the same packets, poisoning traffic after the marked steps.
    fn run_with_poison(packets: &[PacketRecord], poison: &[bool]) -> Vec<String> {
        let mut pipeline = verdict_pipeline(
            packets.iter().cloned(),
            FakeClock::new(),
            FakeMetrics::new(),
        );
        let mut steps = Vec::new();
        let mut index = 0;
        loop {
            let step = pipeline.run_next().expect("packet");
            steps.push(format!("{step:?}"));
            if step == PipelineStep::Shutdown {
                break;
            }
            if poison[index % poison.len()] {
                poison_traffic(&mut pipeline);
            }
            index += 1;
        }
        steps
    }

    proptest! {
        #[test]
        fn traffic_never_changes_the_candidate(poison in prop::collection::vec(any::<bool>(), 1..6)) {
            let packets = tls_flow_packets(47_300, 500, 700);
            let clean = run_with_poison(&packets, &vec![false; poison.len()]);
            let poisoned = run_with_poison(&packets, &poison);
            prop_assert_eq!(poisoned, clean);
        }
    }
}

#[test]
fn rst_protection_drops_injected_rst_and_forwards_server_and_local_rst() {
    let client_injected = 48_100_u16;
    let client_server = 48_101_u16;
    let client_local = 48_102_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);

    let packets = vec![
        // Flow 1: server SYN-ACK TTL 47 (17 hops), then DPI injects RST TTL 60 (4 hops -> Injector).
        outbound_on(generate::HTTPS_PORT, client_injected, 10, 0x02, &[]),
        inbound_on(client_injected, 70, 0x12, &[], 47),
        outbound_on(generate::HTTPS_PORT, client_injected, 11, 0x18, &hello),
        inbound_on(client_injected, 71, 0x04, &[], 60), // MUST BE DROPPED
        inbound_on(client_injected, 72, 0x18, &server_hello_record(), 47),
        // Flow 2: real server RST (TTL 47 == SYN-ACK TTL) -> MUST BE FORWARDED.
        outbound_on(generate::HTTPS_PORT, client_server, 10, 0x02, &[]),
        inbound_on(client_server, 70, 0x12, &[], 47),
        outbound_on(generate::HTTPS_PORT, client_server, 11, 0x18, &hello),
        inbound_on(client_server, 71, 0x04, &[], 47),
        // Flow 3: local RST (TTL 64 -> 0 hops -> Local) -> MUST BE FORWARDED.
        outbound_on(generate::HTTPS_PORT, client_local, 10, 0x02, &[]),
        inbound_on(client_local, 70, 0x12, &[], 47),
        outbound_on(generate::HTTPS_PORT, client_local, 11, 0x18, &hello),
        inbound_on(client_local, 71, 0x04, &[], 64),
    ];

    let metrics = FakeMetrics::new();
    let mut cfg = config();
    cfg.drop_injected_rst = true;
    let mut pipeline = Pipeline::new(
        cfg,
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::apply_to(generate::ALLOWED_HOST, "split"));

    let mut dropped_steps = 0usize;
    loop {
        match pipeline.run_next().expect("packet processed") {
            PipelineStep::Dropped => dropped_steps += 1,
            PipelineStep::Shutdown => break,
            _ => {}
        }
    }

    assert_eq!(dropped_steps, 1, "only the injected RST must be dropped");
    assert_eq!(metrics.counter("pipeline.tcp.rst_dropped"), 1);
    assert!(
        pipeline.controller().bans().is_empty(),
        "dropping the spoofed RST must not poison or ban the strategy"
    );
}
