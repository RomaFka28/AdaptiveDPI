//! P2 replay corpora: one integration test per verdict corpus.
//!
//! Every test replays synthetic IPv4/TCP packets through the real pipeline and
//! asserts only on the exposed detect.* counters (plus the TCP phase window for
//! the blackhole corpus, which has no detect counter of its own). Helpers are
//! copied from tests/pipeline.rs on purpose: each integration test file is its
//! own crate and cannot import helpers from another one.

use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_core::pipeline::{Pipeline, PipelineConfig, PipelineStep};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::traits::{Clock, Controller};
use adpi_model::{AuditEvent, Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{fix_ipv4_checksum, fix_tcp_checksum};
use adpi_strategies::Strategy;

#[allow(dead_code)]
#[path = "../../../tests/fixtures/generate.rs"]
mod generate;

/// Minimal controller: applies one strategy to one domain, or to every domain.
struct TestController {
    decision: Decision,
    allowed: Option<DomainName>,
}

impl TestController {
    fn apply_to(domain: &str, strategy: &str) -> Self {
        Self {
            decision: Decision::Apply(StrategyId::new(strategy)),
            allowed: Some(DomainName::parse(domain).expect("valid test domain")),
        }
    }

    fn always(decision: Decision) -> Self {
        Self {
            decision,
            allowed: None,
        }
    }
}

impl Controller for TestController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if self
            .allowed
            .as_ref()
            .is_some_and(|allowed| domain != Some(allowed))
        {
            return Decision::Direct;
        }
        self.decision.clone()
    }

    fn observe(&self, _event: &AuditEvent) {}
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

type ReplayPipeline = Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    InMemoryResolver,
    TestController,
>;

fn replay_pipeline(
    packets: impl IntoIterator<Item = PacketRecord>,
    clock: FakeClock,
    metrics: FakeMetrics,
) -> ReplayPipeline {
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

fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("valid IPv4 header");
    fix_tcp_checksum(packet.bytes_mut()).expect("valid TCP segment");
    packet
}

/// Outbound TCP packet on the server port from the given client port.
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

/// Client fatal certificate alert with the given description.
fn client_cert_alert(description: u8) -> Vec<u8> {
    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description]
}

/// Runs the source to shutdown.
fn drain(pipeline: &mut ReplayPipeline) {
    while pipeline.run_next().expect("packet is processed") != PipelineStep::Shutdown {}
}

/// One connection up to ClientHello: SYN, SYN-ACK, Hello.
fn tls_prefix(client: u16, base: u32, host: &str, synack_ttl: u8) -> Vec<PacketRecord> {
    let hello = generate::tls_client_hello_payload(host);
    vec![
        outbound_on(generate::HTTPS_PORT, client, base, 0x02, &[]),
        inbound_on(client, base + 50, 0x12, &[], synack_ttl),
        outbound_on(generate::HTTPS_PORT, client, base + 1, 0x18, &hello),
    ]
}

#[test]
fn unknown_post_hello_resets_latch_tls_failing_once_per_hour() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [48_000u16, 48_001, 48_002].into_iter().enumerate() {
        let base = 100 + u32::try_from(index).expect("index fits in u32") * 100;
        packets.extend(tls_prefix(client, base, generate::ALLOWED_HOST, 61));
        // RST в 1 хопе при сервере в 3: разница меньше margin 5 -> unknown.
        packets.push(inbound_on(client, base + 60, 0x04, &[], 63));
    }
    let mut pipeline = replay_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.rst_after_hello"),
        3,
        "every reset is a post-hello reset"
    );
    assert_eq!(
        metrics.counter("detect.tls_failing"),
        1,
        "two ports latch TLS failing; the third is inside the one-hour ban"
    );
    assert_eq!(
        metrics.counter("detect.injected_reset"),
        0,
        "an unknown origin is not a confident injection"
    );
}

#[test]
fn confident_injector_resets_latch_injected_reset_not_tls_failing() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [48_100u16, 48_101].into_iter().enumerate() {
        let base = 100 + u32::try_from(index).expect("index fits in u32") * 100;
        // Сервер init 64: TTL 47 -> 17 хопов. Инжектор init 128: TTL 120 -> 8.
        packets.extend(tls_prefix(client, base, generate::ALLOWED_HOST, 47));
        packets.push(inbound_on(client, base + 60, 0x04, &[], 120));
    }
    let mut pipeline = replay_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.injected_reset"),
        1,
        "two ports with confident injector origins latch InjectedReset"
    );
    assert_eq!(
        metrics.counter("detect.tls_failing"),
        0,
        "a confident injection is not a TLS failure"
    );
    assert_eq!(metrics.counter("detect.rst_after_hello"), 2);
}

#[test]
fn zero_hop_reset_is_local_and_feeds_no_strategy_verdict() {
    let metrics = FakeMetrics::new();
    let mut packets = Vec::new();
    for (index, client) in [48_150u16, 48_151].into_iter().enumerate() {
        let base = 100 + u32::try_from(index).expect("index fits in u32") * 100;
        // Сервер в 5 хопах (TTL 59), RST с TTL 64: ноль хопов -> local.
        packets.extend(tls_prefix(client, base, generate::ALLOWED_HOST, 59));
        packets.push(inbound_on(client, base + 60, 0x04, &[], 64));
    }
    let mut pipeline = replay_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.rst_after_hello"),
        2,
        "both resets were classified after hello"
    );
    assert_eq!(
        metrics.counter("detect.tls_failing"),
        0,
        "a local reset is not a TLS failure"
    );
    assert_eq!(
        metrics.counter("detect.injected_reset"),
        0,
        "a zero-hop reset is not an injector"
    );
}

#[test]
fn blackhole_is_only_a_tcp_phase_observation_and_never_a_tls_verdict() {
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let ip = Ipv4Addr::from(generate::SERVER_IP);
    let client = 48_200u16;
    let syn = outbound_on(generate::HTTPS_PORT, client, 10, 0x02, &[]);
    let next = 48_201u16;
    let retry = outbound_on(generate::HTTPS_PORT, next, 20, 0x02, &[]);
    let syn_ack = inbound_on(next, 70, 0x12, &[], 64);
    let mut pipeline = replay_pipeline(
        [syn.clone(), syn.clone(), syn, retry, syn_ack],
        clock.clone(),
        metrics.clone(),
    );

    for _ in 0..3 {
        pipeline.run_next().expect("SYN is processed");
        clock.advance(Duration::from_secs(5));
    }
    // t = 15 s: three SYNs, no SYN-ACK. This is the blackhole shape, and the
    // only place the pipeline exposes it is the TCP phase window.
    let phase = pipeline
        .health()
        .tcp_phase(ip, clock.now())
        .expect("TCP phase");
    assert_eq!(phase.syn, 3, "three SYN retransmissions are observed");
    assert_eq!(phase.syn_ack, 0, "the blackhole had no reply");
    assert_eq!(metrics.counter("detect.syn"), 3);
    assert_eq!(metrics.counter("detect.syn_ack"), 0);

    // A fresh attempt on the same IP gets a SYN-ACK: the TCP-level failure
    // clears and must not turn into a TLS verdict.
    pipeline.run_next().expect("retry SYN is processed");
    pipeline.run_next().expect("SYN-ACK is processed");

    assert_eq!(metrics.counter("detect.syn"), 4);
    assert_eq!(metrics.counter("detect.syn_ack"), 1);
    let phase = pipeline
        .health()
        .tcp_phase(ip, clock.now())
        .expect("TCP phase");
    assert_eq!(phase.syn, 4);
    assert_eq!(phase.syn_ack, 1);
    assert_eq!(phase.connect_reset, 0);
    for counter in [
        "detect.tls_failing",
        "detect.injected_reset",
        "detect.throttled",
        "detect.healthy",
        "detect.intercepted",
    ] {
        assert_eq!(
            metrics.counter(counter),
            0,
            "{counter} must not come from a TCP blackhole"
        );
    }
}

#[test]
fn four_certificate_alerts_on_one_ip_raise_intercepted_once() {
    // Intercepted is an IP property: it needs four different SNI hosts on the
    // SAME address, so four separate IPs could never raise it.
    let metrics = FakeMetrics::new();
    let hosts = ["a.example", "b.example", "c.example", "d.example"];
    let mut packets = Vec::new();
    for (index, host) in hosts.iter().enumerate() {
        let client = 48_300 + u16::try_from(index).expect("index fits in u16");
        let base = 100 + u32::try_from(index).expect("index fits in u32") * 100;
        packets.extend(tls_prefix(client, base, host, 59));
        packets.push(inbound_on(
            client,
            base + 60,
            0x18,
            &server_hello_record(),
            59,
        ));
        packets.push(outbound_on(
            generate::HTTPS_PORT,
            client,
            base + 2,
            0x18,
            &client_cert_alert(42),
        ));
    }
    let mut pipeline = Pipeline::new(
        config(),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(TestController::always(Decision::Apply(StrategyId::new(
        "split",
    ))));

    for _ in 0..3 {
        for _ in 0..5 {
            pipeline.run_next().expect("packet is processed");
        }
    }
    assert_eq!(metrics.counter("detect.client_cert_alert"), 3);
    assert_eq!(
        metrics.counter("detect.intercepted"),
        0,
        "three hosts are not enough"
    );

    for _ in 0..5 {
        pipeline.run_next().expect("packet is processed");
    }
    assert_eq!(metrics.counter("detect.client_cert_alert"), 4);
    assert_eq!(
        metrics.counter("detect.intercepted"),
        1,
        "the fourth host proves interception"
    );
}

#[test]
fn clean_close_after_request_and_server_bytes_is_healthy() {
    let metrics = FakeMetrics::new();
    let client = 48_400u16;
    let mut packets = tls_prefix(client, 100, generate::ALLOWED_HOST, 59);
    packets.push(inbound_on(client, 160, 0x18, &server_hello_record(), 59));
    packets.push(outbound_on(
        generate::HTTPS_PORT,
        client,
        102,
        0x18,
        &tls_record(0x17, 700),
    ));
    packets.push(inbound_on(client, 161, 0x18, &tls_record(0x17, 1024), 59));
    packets.push(outbound_on(generate::HTTPS_PORT, client, 103, 0x11, &[]));
    let mut pipeline = replay_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.healthy"),
        1,
        "a clean FIN after a request and server bytes is healthy"
    );
}

#[test]
fn preconnect_finished_record_with_fin_is_not_healthy() {
    let metrics = FakeMetrics::new();
    let client = 48_450u16;
    let mut packets = tls_prefix(client, 100, generate::ALLOWED_HOST, 59);
    packets.push(inbound_on(client, 160, 0x18, &server_hello_record(), 59));
    // Один маленький app-data record: это Finished, а не запрос.
    packets.push(outbound_on(
        generate::HTTPS_PORT,
        client,
        102,
        0x18,
        &tls_record(0x17, 60),
    ));
    packets.push(inbound_on(client, 161, 0x18, &tls_record(0x17, 1024), 59));
    packets.push(outbound_on(generate::HTTPS_PORT, client, 103, 0x11, &[]));
    let mut pipeline = replay_pipeline(packets, FakeClock::new(), metrics.clone());
    drain(&mut pipeline);

    assert_eq!(
        metrics.counter("detect.client_payload"),
        0,
        "a single Finished record is not client payload"
    );
    assert_eq!(
        metrics.counter("detect.healthy"),
        0,
        "preconnect with no request is not healthy"
    );
}
