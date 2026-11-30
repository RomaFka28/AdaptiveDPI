//! Handshake outcome observer tests.
//!
//! The observer correlates an outbound TLS ClientHello with an inbound
//! ServerHello or RST by FlowKey and the pin TTL. All packets are synthetic:
//! no driver, socket or real traffic is involved.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_FAIL_OPEN_REASSEMBLED, METRIC_INJECTED,
    METRIC_STICKY_DIRECT,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::Controller;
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

fn build(
    clock: &FakeClock,
    packets: impl IntoIterator<Item = PacketRecord>,
    strategies: Vec<Strategy>,
    ttl: Duration,
) -> (ObserverPipeline, FakeMetrics, Rc<RefCell<ObservationLog>>) {
    let strategy = strategies.first().expect("a strategy").id.clone();
    let log = Rc::new(RefCell::new(ObservationLog::default()));
    let metrics = FakeMetrics::new();
    let pipeline = Pipeline::new(
        PipelineConfig {
            flow_ttl: ttl,
            strategies,
            ..PipelineConfig::default()
        },
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ObserverController::new(Rc::clone(&log), &strategy));
    (pipeline, metrics, log)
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
    packet.bytes[12..16].copy_from_slice(&generate::SERVER_IP);
    packet.bytes[16..20].copy_from_slice(&generate::CLIENT_IP);
    packet.bytes[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    packet.bytes[22..24].copy_from_slice(&client_port.to_be_bytes());
    fix_ipv4_checksum(&mut packet.bytes).expect("IPv4 checksum");
    fix_tcp_checksum(&mut packet.bytes).expect("TCP checksum");
    packet.addr = PacketAddr::inbound();
    packet
}

fn inbound_packet(seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    inbound_packet_on(generate::CLIENT_PORT, seq, flags, payload)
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
        if index + 1 == segments.len() {
            assert!(
                matches!(step, PipelineStep::Injected(_)),
                "the final fragment is tail-split"
            );
        }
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
