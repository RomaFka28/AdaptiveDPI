//! Handshake outcome observer tests.
//!
//! The observer correlates an outbound TLS ClientHello with an inbound
//! ServerHello or RST by FlowKey and the pin TTL. All packets are synthetic:
//! no driver, socket or real traffic is involved.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_FAIL_OPEN_REASSEMBLED, METRIC_INJECTED,
    METRIC_STICKY_DIRECT,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Controller, Metrics};
use adpi_core::{
    HandshakeOutcome, HANDSHAKE_FAILURE_METRIC, HANDSHAKE_LATENCY_METRIC, HANDSHAKE_SUCCESS_METRIC,
};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use adpi_strategies::Strategy;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

type ObserverPipeline = Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    InMemoryResolver,
    ObserverController,
>;

#[derive(Debug, Default)]
struct ObservationLog {
    decisions: usize,
    completes: usize,
    outcomes: Vec<(HandshakeOutcome, Duration)>,
}

struct ObserverController {
    log: Rc<RefCell<ObservationLog>>,
    domain: DomainName,
    strategy: StrategyId,
}

impl ObserverController {
    fn new(log: Rc<RefCell<ObservationLog>>, strategy: &StrategyId) -> Self {
        Self {
            log,
            domain: DomainName::parse(generate::ALLOWED_HOST).expect("valid fixture domain"),
            strategy: strategy.clone(),
        }
    }
}

impl Controller for ObserverController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        self.log.borrow_mut().decisions += 1;
        if domain == Some(&self.domain) {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.log.borrow_mut().completes += 1;
    }

    fn record_outcome(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        _now: Duration,
    ) {
        self.log.borrow_mut().outcomes.push((outcome, latency));
    }
}

fn tls_split() -> Strategy {
    Strategy::tls_record_split(StrategyId::new("tls-split"), 5).expect("valid split profile")
}

fn tcp_tail_split(split_at: usize) -> Strategy {
    Strategy::tcp_split(StrategyId::new("tcp-split"), split_at).expect("valid split profile")
}

fn config(strategies: Vec<Strategy>, ttl: Duration) -> PipelineConfig {
    PipelineConfig {
        flow_ttl: ttl,
        strategies: strategies.into(),
        ..PipelineConfig::default()
    }
}

fn build(
    clock: &FakeClock,
    packets: impl IntoIterator<Item = PacketRecord>,
    strategies: Vec<Strategy>,
    ttl: Duration,
) -> (ObserverPipeline, FakeMetrics, Rc<RefCell<ObservationLog>>) {
    build_with_timeout(clock, packets, strategies, ttl, None)
}

fn build_with_timeout(
    clock: &FakeClock,
    packets: impl IntoIterator<Item = PacketRecord>,
    strategies: Vec<Strategy>,
    ttl: Duration,
    timeout: Option<Duration>,
) -> (ObserverPipeline, FakeMetrics, Rc<RefCell<ObservationLog>>) {
    build_with_config(
        clock,
        packets,
        PipelineConfig {
            handshake_outcome_timeout: timeout,
            ..config(strategies, ttl)
        },
    )
}

fn build_with_config(
    clock: &FakeClock,
    packets: impl IntoIterator<Item = PacketRecord>,
    config: PipelineConfig,
) -> (ObserverPipeline, FakeMetrics, Rc<RefCell<ObservationLog>>) {
    let strategy = config
        .strategies
        .iter()
        .next()
        .expect("a strategy")
        .id
        .clone();
    let log = Rc::new(RefCell::new(ObservationLog::default()));
    let metrics = FakeMetrics::new();
    let pipeline = Pipeline::new(
        config,
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ObserverController::new(Rc::clone(&log), &strategy));
    (pipeline, metrics, log)
}

fn syn_on(port: u16) -> PacketRecord {
    with_client_port(
        generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
        port,
    )
}

/// Controller that records the outcome and then panics: the pipeline must
/// contain the panic and still report the already-delivered packet.
struct PanickingOutcomeController {
    log: Rc<RefCell<ObservationLog>>,
    domain: DomainName,
    strategy: StrategyId,
}

impl Controller for PanickingOutcomeController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain == Some(&self.domain) {
            Decision::Apply(self.strategy.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.log.borrow_mut().completes += 1;
    }

    fn record_outcome(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        outcome: HandshakeOutcome,
        latency: Duration,
        _now: Duration,
    ) {
        self.log.borrow_mut().outcomes.push((outcome, latency));
        panic!("controller outcome handler must not unwind the pipeline");
    }
}

/// Metrics sink that panics on handshake counters and observations.
#[derive(Clone, Default)]
struct PanicMetrics {
    handshake_calls: Rc<Cell<usize>>,
}

impl Metrics for PanicMetrics {
    fn increment(&self, metric: &str, _delta: u64) {
        if metric.starts_with("handshake.") {
            self.handshake_calls.set(self.handshake_calls.get() + 1);
            panic!("metrics must not unwind the pipeline");
        }
    }

    fn observe(&self, metric: &str, _value: Duration) {
        if metric.starts_with("handshake.") {
            self.handshake_calls.set(self.handshake_calls.get() + 1);
            panic!("metrics must not unwind the pipeline");
        }
    }
}

fn client_hello(seq: u32) -> PacketRecord {
    generate::tls_client_hello(generate::ALLOWED_HOST, seq)
}

fn server_hello_payload() -> Vec<u8> {
    // TLS handshake record carrying one ServerHello (empty body is enough for
    // the bounded type check; the observer never parses the body).
    vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]
}

fn inbound_packet_on(client_port: u16, seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    let mut packet = generate::tcp_packet(generate::HTTPS_PORT, seq, flags, payload);
    packet.bytes_mut()[12..16].copy_from_slice(&generate::SERVER_IP);
    packet.bytes_mut()[16..20].copy_from_slice(&generate::CLIENT_IP);
    packet.bytes_mut()[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    packet.bytes_mut()[22..24].copy_from_slice(&client_port.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet.addr = PacketAddr::inbound();
    packet
}

fn inbound_packet(seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    inbound_packet_on(generate::CLIENT_PORT, seq, flags, payload)
}

fn with_client_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet
}

fn inbound_server_hello() -> PacketRecord {
    inbound_packet(1_000, TCP_FLAG_PSH | TCP_FLAG_ACK, &server_hello_payload())
}

fn inbound_ack() -> PacketRecord {
    inbound_packet(1_000, TCP_FLAG_ACK, &[])
}

fn inbound_rst() -> PacketRecord {
    inbound_packet(1_000, TCP_FLAG_RST, &[])
}

fn outcomes(log: &Rc<RefCell<ObservationLog>>) -> Vec<HandshakeOutcome> {
    log.borrow()
        .outcomes
        .iter()
        .map(|(outcome, _)| *outcome)
        .collect()
}

#[test]
fn inbound_server_hello_records_success_once_after_direct_reinjection() {
    let clock = FakeClock::new();
    let hello = client_hello(1);
    let server = inbound_server_hello();
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            hello,
            inbound_ack(),
            server.clone(),
            server.clone(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    assert!(matches!(
        pipeline.run_next().expect("SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));
    assert!(outcomes(&log).is_empty());
    assert!(matches!(
        pipeline.run_next().expect("inbound ACK"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        outcomes(&log).is_empty(),
        "an ACK is not handshake evidence"
    );

    clock.advance_ms(2);
    assert_eq!(
        pipeline.run_next().expect("ServerHello"),
        PipelineStep::Forwarded(server.clone()),
        "inbound evidence is reinjected byte-identical"
    );
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Success],
        "the first ServerHello records exactly one success"
    );
    assert_eq!(log.borrow().outcomes[0].1, Duration::from_millis(2));

    assert!(matches!(
        pipeline.run_next().expect("duplicate ServerHello"),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Success],
        "a retransmitted ServerHello must not record a second outcome"
    );
    assert!(
        pipeline
            .sink()
            .sent()
            .iter()
            .any(|packet| packet == &server),
        "the inbound packet reached the sink unchanged"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
    assert_eq!(
        metrics.observations(),
        vec![(
            HANDSHAKE_LATENCY_METRIC.to_owned(),
            Duration::from_millis(2)
        )]
    );
    assert_eq!(log.borrow().completes, 1);
}

#[test]
fn panicking_outcome_controller_delivers_once_without_unwinding() {
    let clock = FakeClock::new();
    let log = Rc::new(RefCell::new(ObservationLog::default()));
    let metrics = FakeMetrics::new();
    let strategy = tls_split();
    let controller = PanickingOutcomeController {
        log: Rc::clone(&log),
        domain: DomainName::parse(generate::ALLOWED_HOST).expect("valid fixture domain"),
        strategy: strategy.id.clone(),
    };
    let mut pipeline = Pipeline::new(
        config(vec![strategy], Duration::from_secs(120)),
        FakePacketSource::new([
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_server_hello(),
        ]),
        FakePacketSink::new(),
        clock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    let server = inbound_server_hello();
    assert_eq!(
        pipeline.run_next().expect("ServerHello"),
        PipelineStep::Forwarded(server.clone())
    );

    assert_eq!(
        pipeline
            .sink()
            .sent()
            .iter()
            .filter(|packet| *packet == &server)
            .count(),
        1,
        "the inbound packet is forwarded exactly once before the outcome"
    );
    assert_eq!(log.borrow().outcomes.len(), 1, "one outcome was attempted");
    assert_eq!(log.borrow().completes, 1);
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
    assert_eq!(
        metrics.observations(),
        vec![(HANDSHAKE_LATENCY_METRIC.to_owned(), Duration::ZERO)]
    );
}

#[test]
fn panicking_handshake_metrics_do_not_unwind_or_lose_the_inbound_packet() {
    let clock = FakeClock::new();
    let metrics = PanicMetrics::default();
    let log = Rc::new(RefCell::new(ObservationLog::default()));
    let strategy = tls_split();
    let controller = ObserverController::new(Rc::clone(&log), &strategy.id);
    let mut pipeline = Pipeline::new(
        config(vec![strategy], Duration::from_secs(120)),
        FakePacketSource::new([
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_server_hello(),
        ]),
        FakePacketSink::new(),
        clock,
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    let server = inbound_server_hello();
    assert_eq!(
        pipeline.run_next().expect("ServerHello"),
        PipelineStep::Forwarded(server.clone())
    );

    assert_eq!(
        pipeline
            .sink()
            .sent()
            .iter()
            .filter(|packet| *packet == &server)
            .count(),
        1,
        "a panicking metrics sink cannot lose the forwarded packet"
    );
    assert_eq!(
        metrics.handshake_calls.get(),
        2,
        "success counter and latency observation were both attempted"
    );
    assert_eq!(log.borrow().outcomes.len(), 1);
    assert_eq!(log.borrow().completes, 1);
}

#[test]
fn inbound_packet_without_a_pin_is_forwarded_and_never_classified() {
    let clock = FakeClock::new();
    let server = inbound_server_hello();
    let (mut pipeline, metrics, log) = build(
        &clock,
        [server.clone()],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    assert_eq!(
        pipeline.run_next().expect("inbound packet"),
        PipelineStep::Forwarded(server.clone())
    );
    assert_eq!(pipeline.sink().sent(), std::slice::from_ref(&server));
    assert_eq!(
        log.borrow().decisions,
        0,
        "unknown inbound traffic must not create a pin or a decision"
    );
    assert!(outcomes(&log).is_empty());
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 0);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn inbound_server_hello_from_another_flow_is_ignored() {
    let clock = FakeClock::new();
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_packet_on(
                generate::CLIENT_PORT + 1,
                1_000,
                TCP_FLAG_PSH | TCP_FLAG_ACK,
                &server_hello_payload(),
            ),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance_ms(3);
    assert!(matches!(
        pipeline.run_next().expect("unrelated ServerHello"),
        PipelineStep::Forwarded(_)
    ));

    assert!(
        outcomes(&log).is_empty(),
        "another five-tuple is not evidence"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 0);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn server_hello_after_the_pin_ttl_is_ignored_and_the_pin_times_out() {
    let clock = FakeClock::new();
    let ttl = Duration::from_millis(10);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_server_hello(),
        ],
        vec![tls_split()],
        ttl,
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(ttl + Duration::from_millis(1));
    assert!(matches!(
        pipeline.run_next().expect("late ServerHello"),
        PipelineStep::Forwarded(_)
    ));

    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "the expired pin must become a timeout, not a late success"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 0);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn a_short_outcome_bound_still_accepts_a_server_hello_before_the_deadline() {
    let clock = FakeClock::new();
    let timeout = Duration::from_secs(3);
    let (mut pipeline, metrics, log) = build_with_timeout(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_server_hello(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
        Some(timeout),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(Duration::from_secs(2));
    pipeline.run_next().expect("ServerHello");

    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Success],
        "a ServerHello before the shorter bound is still a success"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);

    clock.advance(timeout);
    pipeline.prune_pending_handshakes();
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Success],
        "the success released the pin, so no Timeout can follow"
    );
}

#[test]
fn a_packet_after_the_bound_times_out_the_pin_without_an_explicit_prune() {
    let clock = FakeClock::new();
    let timeout = Duration::from_secs(3);
    let (mut pipeline, metrics, log) = build_with_timeout(
        &clock,
        [
            syn_on(generate::CLIENT_PORT),
            client_hello(1),
            syn_on(generate::CLIENT_PORT + 1),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
        Some(timeout),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(timeout);
    pipeline
        .run_next()
        .expect("next packet runs the per-packet reap");

    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "the per-packet gate applies the shortened bound without an explicit prune"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn replace_config_keeps_the_outcome_bound_under_the_startup_flow_ttl() {
    let clock = FakeClock::new();
    let (mut pipeline, metrics, log) = build_with_timeout(
        &clock,
        [
            syn_on(generate::CLIENT_PORT),
            client_hello(1),
            syn_on(generate::CLIENT_PORT + 2),
            syn_on(generate::CLIENT_PORT + 3),
        ],
        vec![tls_split()],
        Duration::from_secs(10),
        Some(Duration::from_secs(4)),
    );

    // The hot reload raises both flow_ttl and the outcome bound. The live table
    // keeps the startup TTL, so the bound must be re-clamped to it.
    pipeline.replace_config(PipelineConfig {
        flow_ttl: Duration::from_secs(999),
        handshake_outcome_timeout: Some(Duration::from_secs(60)),
        strategies: vec![tls_split()].into(),
        ..PipelineConfig::default()
    });

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(Duration::from_secs(5));
    pipeline.run_next().expect("packet before the live ttl");
    assert!(
        outcomes(&log).is_empty(),
        "the bound must not fall back to the old 4 s value"
    );

    clock.advance(Duration::from_secs(5));
    pipeline.run_next().expect("packet at the live ttl");
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "the bound must not stay at the incoming 60 s above the live 10 s ttl"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn capacity_pressure_reaps_an_observed_pin_by_the_shortened_bound() {
    let clock = FakeClock::new();
    let timeout = Duration::from_secs(3);
    let (mut pipeline, metrics, log) = build_with_config(
        &clock,
        [
            syn_on(generate::CLIENT_PORT),
            with_client_port(client_hello(1), generate::CLIENT_PORT),
            syn_on(generate::CLIENT_PORT + 1),
            with_client_port(client_hello(1), generate::CLIENT_PORT + 1),
            syn_on(generate::CLIENT_PORT + 2),
            with_client_port(client_hello(1), generate::CLIENT_PORT + 2),
        ],
        PipelineConfig {
            flow_ttl: Duration::from_secs(120),
            handshake_capacity: 2,
            handshake_outcome_timeout: Some(timeout),
            strategies: vec![tls_split()].into(),
            ..PipelineConfig::default()
        },
    );

    pipeline.run_next().expect("first SYN");
    pipeline.run_next().expect("first ClientHello");
    // Refresh the per-packet reap gate just before the bound expires, so the
    // next packet can only reclaim the first pin through the capacity sweep.
    clock.advance(Duration::from_millis(2_900));
    pipeline.run_next().expect("second SYN");
    pipeline.run_next().expect("second ClientHello");
    assert!(outcomes(&log).is_empty(), "the first pin is not stale yet");

    clock.advance(Duration::from_millis(100));
    pipeline
        .run_next()
        .expect("third SYN under capacity pressure");
    pipeline
        .run_next()
        .expect("third ClientHello reaches the capacity check");
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "the capacity sweep uses the same shortened bound"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn without_the_opt_in_a_silent_handshake_stays_pending() {
    let clock = FakeClock::new();
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(Duration::from_secs(5));
    pipeline.prune_pending_handshakes();

    assert!(
        outcomes(&log).is_empty(),
        "without the opt-in the pin waits for flow_ttl, not for 5 s"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn network_change_releases_observations_without_a_late_success_or_timeout() {
    let clock = FakeClock::new();
    let ttl = Duration::from_secs(10);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_server_hello(),
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
        ],
        vec![tls_split()],
        ttl,
    );
    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    pipeline.cancel_pending_observations();
    assert_eq!(log.borrow().completes, 1);
    pipeline.run_next().expect("late ServerHello");
    assert!(outcomes(&log).is_empty());

    pipeline.run_next().expect("new SYN");
    pipeline.run_next().expect("new ClientHello");
    clock.advance(ttl);
    pipeline.prune_pending_handshakes();
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Timeout]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn timeout_needs_the_full_pin_ttl_and_is_counted_once() {
    let clock = FakeClock::new();
    let ttl = Duration::from_millis(10);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
        ],
        vec![tls_split()],
        ttl,
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(ttl - Duration::from_millis(1));
    pipeline.prune_pending_handshakes();
    assert!(outcomes(&log).is_empty(), "a live pin must not time out");
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);

    clock.advance(Duration::from_millis(1));
    pipeline.prune_pending_handshakes();
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Timeout]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    pipeline.prune_pending_handshakes();
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "a timeout is recorded exactly once"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(log.borrow().completes, 1);
}

#[test]
fn a_single_client_hello_retransmission_is_not_a_failure() {
    let clock = FakeClock::new();
    let hello = client_hello(1);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            hello.clone(),
            hello,
            inbound_server_hello(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("retransmission"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        outcomes(&log).is_empty(),
        "one retransmission is normal TCP loss"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);

    pipeline.run_next().expect("ServerHello");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Success]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn bounded_retransmissions_record_one_retransmit_failure() {
    let clock = FakeClock::new();
    let hello = client_hello(1);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            hello.clone(),
            hello.clone(),
            hello.clone(),
            hello,
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    pipeline.run_next().expect("first retransmission");
    assert!(outcomes(&log).is_empty());
    pipeline.run_next().expect("second retransmission");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Retransmit]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);

    assert!(matches!(
        pipeline.run_next().expect("post-failure retransmission"),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Retransmit],
        "the failure is recorded once and the flow turns direct"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(metrics.counter(METRIC_STICKY_DIRECT), 1);
    assert_eq!(log.borrow().completes, 1);
}

#[test]
fn a_recaptured_output_with_the_same_capture_time_is_not_a_retransmission() {
    let clock = FakeClock::new();
    let mut hello = client_hello(1);
    hello.addr = hello.addr.with_timestamp(7_001);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            hello.clone(),
            hello.clone(),
            hello,
            inbound_server_hello(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    for label in ["recaptured output", "recaptured output again"] {
        assert!(matches!(
            pipeline.run_next().expect(label),
            PipelineStep::Forwarded(_)
        ));
    }
    assert!(
        outcomes(&log).is_empty(),
        "the same capture timestamp is the same packet, not a new TCP send"
    );

    pipeline.run_next().expect("ServerHello");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Success]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn late_server_hello_after_a_partial_sweep_is_timeout_not_success() {
    let clock = FakeClock::new();
    let ttl = Duration::from_secs(2);
    // A different TLS flow triggers a timeout sweep shortly before the first
    // pin expires. The sweep refreshes last_handshake_reap, so the ServerHello
    // that arrives just after the deadline must still be rejected by the pin
    // TTL itself, not by sweep timing.
    let unrelated = with_client_port(
        generate::tls_client_hello(generate::UNKNOWN_HOST, 1),
        generate::CLIENT_PORT + 1,
    );
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            unrelated,
            inbound_server_hello(),
        ],
        vec![tls_split()],
        ttl,
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    clock.advance(Duration::from_millis(1_500));
    assert!(matches!(
        pipeline.run_next().expect("unrelated TLS flow"),
        PipelineStep::Forwarded(_)
    ));
    assert!(outcomes(&log).is_empty(), "the target pin is still live");

    clock.advance(Duration::from_millis(600));
    assert_eq!(
        pipeline.run_next().expect("late ServerHello"),
        PipelineStep::Forwarded(inbound_server_hello())
    );

    assert_eq!(
        outcomes(&log),
        vec![HandshakeOutcome::Timeout],
        "a ServerHello after the pin TTL is a timeout, not success"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 0);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
}

#[test]
fn inbound_reset_records_failure_and_stops_further_mutation() {
    let clock = FakeClock::new();
    let hello = client_hello(1);
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            hello.clone(),
            inbound_rst(),
            hello,
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("RST"),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Reset]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);

    assert!(matches!(
        pipeline.run_next().expect("retransmission after RST"),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Reset]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn inbound_tls_records_other_than_server_hello_are_not_success() {
    let clock = FakeClock::new();
    let certificate = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x0b, 0x00, 0x00, 0x00];
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            inbound_packet(1_000, TCP_FLAG_PSH | TCP_FLAG_ACK, &certificate),
            inbound_server_hello(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    assert!(matches!(
        pipeline.run_next().expect("Certificate record"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        outcomes(&log).is_empty(),
        "only ServerHello is success evidence"
    );

    pipeline.run_next().expect("ServerHello");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Success]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
}

#[test]
fn split_outputs_are_not_treated_as_client_hello_retransmissions() {
    let clock = FakeClock::new();
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let first = generate::tcp_packet(
        generate::HTTPS_PORT,
        1,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &payload[..5],
    );
    let second = generate::tcp_packet(
        generate::HTTPS_PORT,
        6,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &payload[5..],
    );
    let (mut pipeline, metrics, log) = build(
        &clock,
        [
            generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b""),
            client_hello(1),
            first.clone(),
            second.clone(),
            first,
            second,
            inbound_server_hello(),
        ],
        vec![tls_split()],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("ClientHello");
    for label in [
        "first split output",
        "second split output",
        "replayed first half",
        "replayed second half",
    ] {
        assert!(matches!(
            pipeline.run_next().expect(label),
            PipelineStep::Forwarded(_)
        ));
    }
    assert!(
        outcomes(&log).is_empty(),
        "split halves are not retransmissions of the ClientHello"
    );

    pipeline.run_next().expect("ServerHello");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Success]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn local_send_error_on_held_tail_releases_observation_even_after_retry() {
    let clock = FakeClock::new();
    let ttl = Duration::from_secs(10);
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let segments = generate::tcp_segments(&payload, generate::HTTPS_PORT, 1, payload.len() / 2);
    let syn = generate::tcp_packet(generate::HTTPS_PORT, 0, TCP_FLAG_SYN, b"");
    let strategy = tcp_tail_split(payload.len() - 5);
    let log = Rc::new(RefCell::new(ObservationLog::default()));
    let controller = ObserverController::new(Rc::clone(&log), &strategy.id);
    let mut pipeline = Pipeline::new(
        config(vec![strategy], ttl),
        FakePacketSource::new(std::iter::once(syn).chain(segments.iter().cloned())),
        FakePacketSink::failing_after(2),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(controller);
    pipeline.run_next().expect("SYN");
    for _ in &segments {
        assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Held);
    }
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    assert!(pipeline.run_next().is_err());
    assert_eq!(log.borrow().completes, 1);
    assert!(matches!(
        pipeline.run_next().unwrap(),
        PipelineStep::Injected(_)
    ));
    clock.advance(ttl);
    pipeline.prune_pending_handshakes();
    assert!(outcomes(&log).is_empty());
    assert_eq!(log.borrow().completes, 1);
}

#[test]
fn reassembled_tail_split_observes_success_without_false_retransmit() {
    let clock = FakeClock::new();
    let payload = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let chunk = payload.len() / 2;
    let split_at = payload.len() - 5;
    let segments = generate::tcp_segments(&payload, generate::HTTPS_PORT, 1, chunk);
    let tail = segments.last().expect("at least one segment").clone();
    let mut packets = vec![generate::tcp_packet(
        generate::HTTPS_PORT,
        0,
        TCP_FLAG_SYN,
        b"",
    )];
    packets.extend(segments.iter().cloned());
    packets.push(tail);
    packets.push(inbound_server_hello());

    let (mut pipeline, metrics, log) = build(
        &clock,
        packets,
        vec![tcp_tail_split(split_at)],
        Duration::from_secs(120),
    );

    pipeline.run_next().expect("SYN");
    for index in 0..segments.len() {
        let step = pipeline
            .run_next()
            .unwrap_or_else(|error| panic!("segment {index}: {error}"));
        assert_eq!(
            step,
            PipelineStep::Held,
            "segment {index} is held until the record is complete"
        );
    }
    for index in 0..2 {
        assert!(
            matches!(
                pipeline.run_next().expect("released piece"),
                PipelineStep::Injected(_)
            ),
            "released piece {index} is injected"
        );
    }
    assert!(matches!(
        pipeline.run_next().expect("retransmitted tail"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        outcomes(&log).is_empty(),
        "a reassembled tail has no single-segment identity to call a retransmission"
    );

    pipeline.run_next().expect("ServerHello");
    assert_eq!(outcomes(&log), vec![HandshakeOutcome::Success]);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
}
