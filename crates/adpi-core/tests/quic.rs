//! End-to-end tests for the opt-in UDP/QUIC pipeline branch.
//!
//! The real captured datagram is itself a valid QUIC Initial produced by the
//! fake builder; the parser decrypts it, and the pipeline takes the UDP branch
//! before the TCP-only guard. No network, driver or adaptive scoring is used.

use std::collections::BTreeMap;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_DIRECT, METRIC_FAIL_OPEN, METRIC_INJECTED,
    METRIC_SINK_ERRORS, METRIC_UDP_CAPTURED, METRIC_UDP_FAIL_OPEN, METRIC_UDP_FAKE_SENT,
    METRIC_UDP_INITIAL, METRIC_UDP_NOT_ALLOWED, METRIC_UDP_NO_SNI, METRIC_UDP_TRANSFORMED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::rules::RuleCandidates;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::QuicPipelineConfig;
use adpi_model::{DomainName, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{checksum16, parse_quic_initial, PacketView};
use adpi_strategies::quic_fake::{fake_initial, QuicFakeProfile};

const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
const CLIENT_PORT: u16 = 51_515;
const QUIC_PORT: u16 = 443;
const DECOY_HOST: &str = "decoy.example.org";

/// Builds a well-formed IPv4/UDP datagram with correct checksums.
fn udp_packet(dst_port: u16, payload: &[u8]) -> PacketRecord {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&CLIENT_IP);
    bytes[16..20].copy_from_slice(&SERVER_IP);
    let header = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header.to_be_bytes());
    bytes[20..22].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
    bytes[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    bytes[28..].copy_from_slice(payload);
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
    PacketRecord::new(bytes, PacketAddr::outbound())
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("valid test domain")
}

/// Builds a valid QUIC Initial datagram that carries the given SNI.
fn quic_capture(sni: &str) -> PacketRecord {
    let placeholder = udp_packet(QUIC_PORT, &[0u8; 1200]);
    let address = PacketAddr::outbound();
    let view = PacketView::parse(&placeholder.bytes, &address).expect("placeholder parses");
    let profile = QuicFakeProfile::new(domain(sni), 3, 1).expect("valid profile");
    let fakes = fake_initial(&view, &profile);
    assert_eq!(fakes.len(), 1);
    PacketRecord::new(fakes[0].bytes.clone(), address)
}

/// Pipeline config with QUIC enabled for exactly one allowlisted domain.
fn quic_config(allowed: &str, ttl: u8, repeats: u8) -> PipelineConfig {
    let mut exact = BTreeMap::new();
    exact.insert(domain(allowed), vec![StrategyId::new("direct")]);
    PipelineConfig {
        quic: Some(QuicPipelineConfig {
            fake: QuicFakeProfile::new(domain(DECOY_HOST), ttl, repeats)
                .expect("valid fake profile"),
            allowlist: RuleCandidates::from_exact(exact),
        }),
        ..PipelineConfig::default()
    }
}

fn pipeline_with(
    config: PipelineConfig,
    packet: PacketRecord,
    sink: FakePacketSink,
) -> (
    Pipeline<
        FakePacketSource,
        FakePacketSink,
        FakeClock,
        FakeMetrics,
        InMemoryResolver,
        adpi_core::pipeline::DirectController,
    >,
    FakeMetrics,
) {
    let metrics = FakeMetrics::new();
    let pipeline = Pipeline::new(
        config,
        FakePacketSource::new([packet]),
        sink,
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    (pipeline, metrics)
}

#[test]
fn allowlisted_sni_sends_fakes_then_the_original_once() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 4, 3),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("allowed UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 4, "three fakes and one original");
    for fake in &sent[..3] {
        assert!(fake.addr.impostor, "fakes are impostor packets");
        let view = PacketView::parse(&fake.bytes, &fake.addr).expect("fake parses");
        assert_eq!(view.ipv4().ttl, 4);
        let initial = parse_quic_initial(view.udp().expect("UDP").payload).expect("fake decrypts");
        assert_eq!(initial.sni.as_deref(), Some(DECOY_HOST));
    }
    assert_eq!(
        sent[3], original,
        "the original datagram is last and unchanged"
    );
    assert!(!sent[3].addr.impostor);

    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 3);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 0);
}

#[test]
fn unknown_sni_stays_direct_without_fakes() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("other.example", 3, 2),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("unknown UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 0);
}

#[test]
fn a_datagram_without_a_quic_initial_stays_direct() {
    let packet = udp_packet(QUIC_PORT, &[0xde_u8; 1200]);
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("garbage UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(
        metrics.counter(METRIC_FAIL_OPEN),
        0,
        "UDP fail-open is separate"
    );

    // A structurally valid Initial whose ciphertext was altered must fail
    // authentication and keep the original only.
    let mut tampered = quic_capture("blocked.example");
    tampered.bytes[200] ^= 0x80;
    let tampered_original = tampered.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        tampered,
        FakePacketSink::new(),
    );
    assert_eq!(
        pipeline.run_next().expect("tampered UDP is processed"),
        PipelineStep::Forwarded(tampered_original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[tampered_original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
}

#[test]
fn short_udp_443_never_reaches_the_parser() {
    let packet = udp_packet(QUIC_PORT, &[0u8; 64]);
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("short UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
}

#[test]
fn disabled_quic_keeps_udp_byte_identical() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) =
        pipeline_with(PipelineConfig::default(), packet, FakePacketSink::new());

    assert_eq!(
        pipeline.run_next().expect("UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 0);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
}

#[test]
fn inbound_udp_443_and_other_ports_are_not_captured() {
    let mut inbound = quic_capture("blocked.example");
    inbound.addr = PacketAddr::inbound();
    let original = inbound.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        inbound,
        FakePacketSink::new(),
    );
    assert_eq!(
        pipeline.run_next().expect("inbound UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 0);

    let dns = udp_packet(53, &[0u8; 1200]);
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        dns,
        FakePacketSink::new(),
    );
    pipeline.run_next().expect("DNS is processed");
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 0);
}

#[test]
fn a_failed_fake_delivery_still_delivers_the_original_exactly_once() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        packet,
        FakePacketSink::failing_after(0),
    );

    assert_eq!(
        pipeline.run_next().expect("failed fake falls back"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(
        pipeline.sink().sent(),
        &[original],
        "the original is delivered once and the abandoned fake is not"
    );
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
}

#[test]
fn a_second_fake_failure_keeps_the_first_fake_and_the_original() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        packet,
        FakePacketSink::failing_after(1),
    );

    pipeline.run_next().expect("second fake fails open");
    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].addr.impostor);
    assert_eq!(sent[1], original);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
}

#[test]
fn replace_config_enables_the_udp_branch_for_later_datagrams() {
    let first = quic_capture("blocked.example");
    let second = quic_capture("blocked.example");
    let first_original = first.clone();
    let second_original = second.clone();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new([first, second]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("disabled QUIC is processed"),
        PipelineStep::Forwarded(first_original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[first_original]);

    pipeline.replace_config(quic_config("blocked.example", 3, 2));
    assert_eq!(
        pipeline.run_next().expect("enabled QUIC is processed"),
        PipelineStep::Forwarded(second_original.clone())
    );
    let sent = pipeline.sink().sent();
    assert_eq!(
        sent.len(),
        4,
        "one original, then two fakes and one original"
    );
    assert!(sent[1].addr.impostor && sent[2].addr.impostor);
    assert_eq!(sent[3], second_original);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
}

#[test]
fn the_original_datagram_is_never_mutated() {
    let packet = quic_capture("blocked.example");
    let original_bytes = packet.bytes.clone();
    let original = packet.clone();
    let (mut pipeline, _metrics) = pipeline_with(
        quic_config("blocked.example", 3, 2),
        packet,
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("processed");
    let sent = pipeline.sink().sent();
    assert_eq!(sent.last(), Some(&original));
    assert_eq!(sent.last().expect("original").bytes, original_bytes);
}
