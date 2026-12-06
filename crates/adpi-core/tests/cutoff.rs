//! Bounded per-flow packet inspection (the `max_data_packets` cutoff).
//!
//! Packets are synthetic and the clock, source, sink and metrics are fakes, so
//! every run is deterministic. The tests prove that the cutoff skips work only
//! for an already decided flow, never for a SYN, an unresolved handshake or a
//! flow whose classification is still pending.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_DIRECT, METRIC_FAST_DIRECT, METRIC_FLOW_REUSE,
    METRIC_INJECTED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Controller, HandshakeOutcome};
use adpi_core::{HANDSHAKE_FAILURE_METRIC, HANDSHAKE_SUCCESS_METRIC};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use adpi_strategies::Strategy;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

/// Controller that applies one strategy to every classified domain and records
/// handshake outcomes, so a test can prove the cutoff never re-decides a flow.
#[derive(Default)]
struct CutoffController {
    decides: Cell<usize>,
    completes: Cell<usize>,
    outcomes: RefCell<Vec<HandshakeOutcome>>,
}

impl CutoffController {
    fn decisions(&self) -> usize {
        self.decides.get()
    }

    fn outcomes(&self) -> std::cell::Ref<'_, Vec<HandshakeOutcome>> {
        self.outcomes.borrow()
    }

    fn completes(&self) -> usize {
        self.completes.get()
    }
}

impl Controller for CutoffController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        self.decides.set(self.decides.get() + 1);
        if domain.is_some() {
            Decision::Apply(StrategyId::new("split"))
        } else {
            Decision::Direct
        }
    }

    fn record_outcome(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        outcome: HandshakeOutcome,
        _latency: Duration,
        _now: Duration,
    ) {
        self.outcomes.borrow_mut().push(outcome);
    }

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.completes.set(self.completes.get() + 1);
    }

    fn observe(&self, _event: &AuditEvent) {}
}

type CutoffPipeline = Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    InMemoryResolver,
    CutoffController,
>;

fn config(max_data_packets: u32) -> PipelineConfig {
    PipelineConfig {
        max_data_packets,
        strategies: vec![Strategy::tcp_split(StrategyId::new("split"), 5).expect("split profile")]
            .into(),
        ..PipelineConfig::default()
    }
}

fn build(
    max_data_packets: u32,
    packets: impl IntoIterator<Item = PacketRecord>,
) -> (CutoffPipeline, FakeMetrics) {
    let metrics = FakeMetrics::new();
    let pipeline = Pipeline::new(
        config(max_data_packets),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(CutoffController::default());
    (pipeline, metrics)
}

fn syn(port: u16, seq: u32) -> PacketRecord {
    generate::tcp_packet(port, seq, TCP_FLAG_SYN, b"")
}

fn http_head(seq: u32) -> PacketRecord {
    generate::http_get(generate::ALLOWED_HOST, seq)
}

fn http_data(seq: u32) -> PacketRecord {
    generate::tcp_packet(
        generate::HTTP_PORT,
        seq,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        b"HTTP/1.1 200 OK\r\n\r\nbody",
    )
}

fn tls_data(seq: u32) -> PacketRecord {
    generate::tcp_packet(
        generate::HTTPS_PORT,
        seq,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4],
    )
}

fn inbound_packet(seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    let mut packet = generate::tcp_packet(generate::HTTPS_PORT, seq, flags, payload);
    packet.bytes_mut()[12..16].copy_from_slice(&generate::SERVER_IP);
    packet.bytes_mut()[16..20].copy_from_slice(&generate::CLIENT_IP);
    packet.bytes_mut()[20..22].copy_from_slice(&generate::HTTPS_PORT.to_be_bytes());
    packet.bytes_mut()[22..24].copy_from_slice(&generate::CLIENT_PORT.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet.addr = PacketAddr::inbound();
    packet
}

fn server_hello() -> PacketRecord {
    // TLS handshake record carrying the beginning of a ServerHello. The
    // observer only reads the record header and the handshake type.
    inbound_packet(
        1_000,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00],
    )
}

#[test]
fn zero_limit_never_takes_the_fast_path() {
    let (mut pipeline, metrics) = build(
        0,
        [
            syn(generate::HTTP_PORT, 0),
            http_head(1),
            http_data(100),
            http_data(200),
            http_data(300),
            http_data(400),
            http_data(500),
        ],
    );

    assert!(matches!(
        pipeline.run_next().expect("SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("HTTP head"),
        PipelineStep::Injected(_)
    ));
    for _ in 0..5 {
        assert!(matches!(
            pipeline.run_next().expect("data segment"),
            PipelineStep::Forwarded(_)
        ));
    }

    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        0,
        "a zero limit keeps the previous per-packet path"
    );
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "the flow is decided once and every data segment stays on the old path"
    );
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
}

#[test]
fn the_limit_forwards_the_next_data_packet_direct_and_counts_it() {
    let (mut pipeline, metrics) = build(
        3,
        [
            syn(generate::HTTP_PORT, 0),
            http_head(1),
            http_data(100),
            http_data(200),
            http_data(300),
            http_data(400),
        ],
    );

    pipeline.run_next().expect("SYN");
    assert!(matches!(
        pipeline.run_next().expect("HTTP head"),
        PipelineStep::Injected(_)
    ));
    for _ in 0..2 {
        assert!(matches!(
            pipeline.run_next().expect("segment under the limit"),
            PipelineStep::Forwarded(_)
        ));
    }
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        0,
        "three data packets are still inspected"
    );

    let fourth = http_data(300);
    assert_eq!(
        pipeline.run_next().expect("first segment past the limit"),
        PipelineStep::Forwarded(fourth.clone()),
        "the fast path forwards the captured packet byte for byte"
    );
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 1);
    assert_eq!(
        pipeline.sink().sent().last(),
        Some(&fourth),
        "the fast path delivers the unchanged original"
    );
    assert_eq!(
        pipeline.controller().decisions(),
        1,
        "the fast path must not consult the controller again"
    );

    pipeline.run_next().expect("next segment");
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 2);
    assert_eq!(pipeline.controller().decisions(), 1);
    // SYN plus five forwarded data segments; the injected head is not direct.
    assert_eq!(metrics.counter(METRIC_DIRECT), 5);
}

#[test]
fn retransmitted_client_hello_keeps_its_budget_after_the_limit() {
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let (mut pipeline, metrics) = build(
        2,
        [
            syn(generate::HTTPS_PORT, 0),
            hello.clone(),
            hello.clone(),
            hello,
        ],
    );

    pipeline.run_next().expect("SYN");
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));
    pipeline.run_next().expect("first retransmission");
    assert!(
        pipeline.controller().outcomes().is_empty(),
        "one retransmission is ordinary TCP loss"
    );
    pipeline.run_next().expect("second retransmission");
    assert_eq!(
        pipeline.controller().outcomes().as_slice(),
        &[HandshakeOutcome::Retransmit],
        "the retransmit budget still fires even when the data count is past the limit"
    );
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        0,
        "a pending TLS handshake blocks the fast path"
    );
}

#[test]
fn a_new_syn_resets_the_data_packet_counter() {
    let (mut pipeline, metrics) = build(
        2,
        [
            syn(generate::HTTP_PORT, 0),
            http_head(1),
            http_data(100),
            http_data(200),
            syn(generate::HTTP_PORT, 1_000),
            http_head(1_001),
        ],
    );

    pipeline.run_next().expect("first SYN");
    assert!(matches!(
        pipeline.run_next().expect("first head"),
        PipelineStep::Injected(_)
    ));
    pipeline.run_next().expect("segment under the limit");
    assert!(matches!(
        pipeline.run_next().expect("segment past the limit"),
        PipelineStep::Forwarded(_)
    ));
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 1);

    pipeline.run_next().expect("reused five-tuple SYN");
    assert!(
        matches!(
            pipeline.run_next().expect("new connection head"),
            PipelineStep::Injected(_)
        ),
        "a new SYN starts counting from zero and classifies again"
    );
    assert_eq!(metrics.counter(METRIC_FLOW_REUSE), 1);
    assert_eq!(pipeline.controller().decisions(), 2);
    assert_eq!(metrics.counter(METRIC_INJECTED), 2);
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        1,
        "only the abandoned connection took the fast path"
    );
}

#[test]
fn inbound_evidence_is_still_inspected_while_the_flow_uses_the_fast_path() {
    let hello = generate::tls_client_hello(generate::ALLOWED_HOST, 1);
    let server = server_hello();
    let reset = inbound_packet(2_000, TCP_FLAG_RST, b"");
    let (mut pipeline, metrics) = build(
        2,
        [
            syn(generate::HTTPS_PORT, 0),
            hello,
            server.clone(),
            tls_data(100),
            tls_data(200),
            reset.clone(),
        ],
    );

    pipeline.run_next().expect("SYN");
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));
    assert_eq!(
        pipeline.run_next().expect("ServerHello"),
        PipelineStep::Forwarded(server.clone())
    );
    assert_eq!(
        pipeline.controller().outcomes().as_slice(),
        &[HandshakeOutcome::Success]
    );

    pipeline.run_next().expect("segment under the limit");
    pipeline.run_next().expect("segment past the limit");
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 1);

    assert_eq!(
        pipeline.run_next().expect("inbound RST"),
        PipelineStep::Forwarded(reset.clone()),
        "inbound packets are reinjected byte-identical, fast path or not"
    );
    assert_eq!(
        pipeline.controller().outcomes().as_slice(),
        &[HandshakeOutcome::Success],
        "the completed pin cannot produce a second outcome"
    );
    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 0);
    assert_eq!(
        pipeline
            .sink()
            .sent()
            .iter()
            .filter(|packet| *packet == &reset)
            .count(),
        1,
        "the inbound packet reaches the sink exactly once"
    );
}

#[test]
fn an_unclassified_flow_never_takes_the_fast_path() {
    let garbage = |seq: u32| {
        generate::tcp_packet(
            generate::HTTP_PORT,
            seq,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            b"not an http request",
        )
    };
    let (mut pipeline, metrics) = build(
        1,
        [
            syn(generate::HTTP_PORT, 0),
            garbage(1),
            garbage(100),
            garbage(200),
            garbage(300),
        ],
    );

    for _ in 0..5 {
        assert!(matches!(
            pipeline.run_next().expect("unclassifiable segment"),
            PipelineStep::Forwarded(_)
        ));
    }
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "nothing was classified, so policy was never consulted"
    );
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        0,
        "an unresolved flow must keep taking the existing path"
    );
}

#[test]
fn an_open_hold_does_not_take_the_fast_path_and_a_flushed_flow_does() {
    // A well-formed TLS record header that declares a 4 KiB ClientHello
    // while only the first 64 body bytes are present: every continuation is a
    // valid prefix, so the hold stays open. Only after a non-contiguous
    // continuation flushes it does the later segment take the cutoff.
    let declared_body_len = 4_000_u32;
    let mut truncated = vec![0x16, 0x03, 0x01];
    truncated.extend_from_slice(&u16::try_from(declared_body_len + 4).unwrap().to_be_bytes());
    truncated.push(0x01);
    truncated.extend_from_slice(&declared_body_len.to_be_bytes()[1..]);
    truncated.extend_from_slice(&[0x03; 64]);
    let more = |seq: u32| {
        generate::tcp_packet(
            generate::HTTPS_PORT,
            seq,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            b"continuation",
        )
    };
    let (mut pipeline, metrics) = build(
        1,
        [
            syn(generate::HTTPS_PORT, 0),
            generate::tcp_packet(
                generate::HTTPS_PORT,
                1,
                TCP_FLAG_PSH | TCP_FLAG_ACK,
                &truncated,
            ),
            more(1 + truncated.len() as u32),
            more(200),
            more(300),
        ],
    );

    while pipeline.run_next().expect("incomplete ClientHello") != PipelineStep::Shutdown {}
    assert_eq!(
        pipeline.controller().decisions(),
        0,
        "the truncated ClientHello never completes, so it is never decided"
    );
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        1,
        "the cutoff applies only after the failed hold is flushed and the flow is direct"
    );
}

#[test]
fn the_fast_path_keeps_the_http_pin_alive() {
    let clock = FakeClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            max_data_packets: 1,
            flow_ttl: Duration::from_secs(10),
            ..config(1)
        },
        FakePacketSource::new([syn(generate::HTTP_PORT, 0), http_head(1), http_data(100)]),
        FakePacketSink::new(),
        clock.clone(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(CutoffController::default());

    pipeline.run_next().expect("SYN");
    pipeline.run_next().expect("HTTP head");
    clock.advance_ms(6_000);
    pipeline.run_next().expect("data segment on the fast path");
    assert_eq!(pipeline.controller().completes(), 0);

    // Without refreshing last_seen on the fast path the pin would look stale
    // at 12 s and the explicit prune would release it mid-download.
    clock.advance_ms(6_000);
    pipeline.prune_pending_handshakes();
    assert_eq!(
        pipeline.controller().completes(),
        0,
        "an active fast-path flow must keep its HTTP pin alive"
    );
}
