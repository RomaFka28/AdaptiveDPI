//! End-to-end tests for the opt-in UDP/QUIC pipeline branch.
//!
//! The real captured datagram is itself a valid QUIC Initial produced by the
//! fake builder; the parser decrypts it, and the pipeline takes the UDP branch
//! before the TCP-only guard. No network, driver or adaptive scoring is used.

use std::collections::BTreeMap;
use std::time::Duration;

use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineError, PipelineStep, SinkDelivery, METRIC_DIRECT,
    METRIC_FAIL_OPEN, METRIC_INJECTED, METRIC_SINK_ERRORS, METRIC_UDP_CAPTURED,
    METRIC_UDP_FAIL_OPEN, METRIC_UDP_FAKE_SENT, METRIC_UDP_FRAGMENTED, METRIC_UDP_INITIAL,
    METRIC_UDP_NOT_ALLOWED, METRIC_UDP_NO_SNI, METRIC_UDP_REASSEMBLED, METRIC_UDP_TRANSFORMED,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::rules::RuleCandidates;
use adpi_core::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_core::QuicPipelineConfig;
use adpi_model::{DomainName, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::quic_crypto::{
    aes128_gcm_seal, aes128_header_protection_mask, quic_nonce, quic_v1_initial_keys,
};
use adpi_packet::{checksum16, parse_quic_initial, sum16, PacketView};
use adpi_strategies::quic_fake::{fake_initial, QuicFakeProfile};
use adpi_strategies::VoiceFakeProfile;

const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
const CLIENT_PORT: u16 = 51_515;
const QUIC_PORT: u16 = 443;
const DECOY_HOST: &str = "decoy.example.org";
const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// Writes a two-byte QUIC variable-length integer (values below 16384).
fn write_varint(buffer: &mut Vec<u8>, value: usize) {
    assert!(value < 16_384);
    buffer.push(0x40 | ((value >> 8) as u8 & 0x3f));
    buffer.push(value as u8);
}

/// Builds one client Initial carrying the given CRYPTO fragments.
///
/// Offsets are explicit so a test can split a handshake across datagrams with
/// holes, exactly like Chrome does. The packet number defaults to one; use
/// [`initial_with_pn`] when a test needs a retransmission or a new attempt.
fn initial_with_fragments(fragments: &[(u64, &[u8])]) -> Vec<u8> {
    initial_with_pn(fragments, 1)
}

/// Builds one client Initial with an explicit QUIC packet number.
///
/// The packet number is what separates a retransmission of the same Initial
/// (same number) from a new handshake attempt (fresh number).
fn initial_with_pn(fragments: &[(u64, &[u8])], packet_number: u64) -> Vec<u8> {
    initial_with_dcid_and_pn(&CONNECTION_ID, fragments, packet_number)
}

/// Builds one client Initial with explicit DCID and QUIC packet number.
fn initial_with_dcid_and_pn(
    dcid: &[u8],
    fragments: &[(u64, &[u8])],
    packet_number: u64,
) -> Vec<u8> {
    assert!(dcid.len() <= 20, "QUIC v1 caps DCID at 20 bytes");
    let (keys, _) = quic_v1_initial_keys(dcid);
    assert!(packet_number < 1 << 32, "fixture encodes four PN bytes");
    let packet_number_len = 4usize;

    let mut header = vec![0xc3, 0x00, 0x00, 0x00, 0x01, dcid.len() as u8];
    header.extend_from_slice(dcid);
    header.push(0); // source connection id length
    header.push(0); // token length

    let mut frames = Vec::new();
    for (offset, data) in fragments {
        frames.push(0x06);
        write_varint(&mut frames, *offset as usize);
        write_varint(&mut frames, data.len());
        frames.extend_from_slice(data);
    }
    let overhead = header.len() + 2 + packet_number_len + 16;
    // At least one minimum-size Initial; larger fixtures grow with the frames.
    let datagram_len = (frames.len() + overhead).max(1200);
    let plaintext_len = datagram_len - overhead;
    frames.resize(plaintext_len, 0x00);

    write_varint(&mut header, packet_number_len + plaintext_len + 16);
    let packet_number_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes()[4..]);

    let nonce = quic_nonce(&keys.iv, packet_number);
    let ciphertext = aes128_gcm_seal(&keys.key, &nonce, &header, &frames);
    let mut datagram = header;
    datagram.extend_from_slice(&ciphertext);
    let sample: [u8; 16] = datagram[packet_number_offset + 4..packet_number_offset + 20]
        .try_into()
        .expect("sample is present");
    let mask = aes128_header_protection_mask(&keys.hp, &sample);
    datagram[0] ^= mask[0] & 0x0f;
    for index in 0..packet_number_len {
        datagram[packet_number_offset + index] ^= mask[1 + index];
    }
    datagram
}

/// Builds a ClientHello handshake with a padding extension before the SNI, so
/// the name starts after the first split point used by the tests.
fn client_hello(host: &str, padding: usize) -> Vec<u8> {
    let mut extensions = Vec::new();
    if padding > 0 {
        extensions.extend_from_slice(&[0x00, 0x15]);
        extensions.extend_from_slice(&(padding as u16).to_be_bytes());
        extensions.extend(std::iter::repeat_n(0u8, padding));
    }
    let mut list = vec![0u8];
    list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    list.extend_from_slice(host.as_bytes());
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&(list.len() as u16).to_be_bytes());
    server_name.extend_from_slice(&list);
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_name);
    // One extension after the SNI keeps the name away from the end of the
    // message, so the split fixtures can put it in the middle datagram.
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

/// Builds a well-formed IPv4/UDP datagram with correct checksums.
fn udp_packet(dst_port: u16, payload: &[u8]) -> PacketRecord {
    udp_packet_from(CLIENT_PORT, dst_port, payload)
}

fn udp_packet_from(client_port: u16, dst_port: u16, payload: &[u8]) -> PacketRecord {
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
    bytes[20..22].copy_from_slice(&client_port.to_be_bytes());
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
            action: adpi_core::QuicAction::Fake,
            fake: Some(
                QuicFakeProfile::new(domain(DECOY_HOST), ttl, repeats).expect("valid fake profile"),
            ),
            allowlist: RuleCandidates::from_exact(exact),
            fragment_bytes: 0,
            voice: None,
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    }
}

/// Pipeline config that enables fragmentation at `fragment_bytes`.
fn fragmented_quic_config(allowed: &str, fragment_bytes: u32) -> PipelineConfig {
    let mut config = quic_config(allowed, 3, 1);
    let quic = config.quic.as_mut().expect("QUIC is enabled");
    quic.fragment_bytes = fragment_bytes;
    config
}

fn pipeline_with_packets(
    config: PipelineConfig,
    packets: Vec<PacketRecord>,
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
        FakePacketSource::new(packets),
        sink,
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    (pipeline, metrics)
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
        assert_eq!(view.ttl(), 4);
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
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 0);
    assert_eq!(
        metrics.counter(METRIC_UDP_REASSEMBLED),
        0,
        "the name came from a single datagram"
    );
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
    tampered.bytes_mut()[200] ^= 0x80;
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

/// Splits a ClientHello across two Initials the way Chrome does: the first
/// datagram holds the start and the tail, the second the SNI-carrying middle.
fn split_initial_pair(host: &str) -> (PacketRecord, PacketRecord) {
    split_initial_pair_with_pn(host, 1)
}

/// Same split as [`split_initial_pair`] with an explicit packet number, so a
/// test can replay the attempt or start a new one.
fn split_initial_pair_with_pn(host: &str, packet_number: u64) -> (PacketRecord, PacketRecord) {
    let hello = client_hello(host, 40);
    assert!(hello.len() > 118, "fixture is long enough for three parts");
    let first = udp_packet(
        QUIC_PORT,
        &initial_with_pn(&[(0, &hello[..70]), (118, &hello[118..])], packet_number),
    );
    let second = udp_packet(
        QUIC_PORT,
        &initial_with_pn(&[(70, &hello[70..118])], packet_number),
    );
    (first, second)
}

#[test]
fn a_split_client_hello_is_reassembled_and_faked_once() {
    let (first, second) = split_initial_pair("blocked.example");
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![first.clone(), second.clone()],
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline
            .run_next()
            .expect("the start datagram is processed"),
        PipelineStep::Forwarded(first.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 1);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);

    assert_eq!(
        pipeline
            .run_next()
            .expect("the middle datagram is processed"),
        PipelineStep::Forwarded(second.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 4, "start, two fakes, middle");
    assert_eq!(sent[0], first);
    assert!(sent[1].addr.impostor && sent[2].addr.impostor);
    assert_eq!(sent[3], second);
}

#[test]
fn a_longer_same_offset_retransmission_reassembles_the_client_hello() {
    let hello = client_hello("blocked.example", 40);
    let packets = [(0, &hello[..32]), (0, &hello[..70]), (70, &hello[70..])]
        .into_iter()
        .enumerate()
        .map(|(index, fragment)| {
            udp_packet(QUIC_PORT, &initial_with_pn(&[fragment], index as u64 + 1))
        })
        .collect();
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        packets,
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("short prefix");
    pipeline.run_next().expect("extended prefix");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    pipeline.run_next().expect("continuation");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
}

#[test]
fn a_conflicting_complete_initial_cannot_bypass_reassembly() {
    let mut hello = client_hello("blocked.example", 40);
    let short = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello[..32])], 1));
    hello[12] ^= 1;
    let conflicting = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 2));
    hello[12] ^= 1;
    let matching = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 3));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        vec![short, conflicting, matching],
        FakePacketSink::new(),
    );
    pipeline.run_next().expect("short prefix");
    pipeline.run_next().expect("conflicting Initial");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    pipeline.run_next().expect("matching Initial");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
}

#[test]
fn conflicting_repeats_in_one_initial_with_sni_stay_direct() {
    let hello = client_hello("blocked.example", 40);
    let mut conflicting = hello[..32].to_vec();
    conflicting[12] ^= 1;
    let rejected = udp_packet(
        QUIC_PORT,
        &initial_with_pn(&[(0, &hello[..8]), (0, &hello), (0, &conflicting)], 1),
    );
    let matching = udp_packet(
        QUIC_PORT,
        &initial_with_pn(&[(0, &hello[..8]), (0, &hello), (0, &hello[..32])], 2),
    );
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        vec![rejected.clone(), matching],
        FakePacketSink::new(),
    );
    assert_eq!(
        pipeline.run_next().expect("conflicting frames"),
        PipelineStep::Forwarded(rejected)
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    pipeline.run_next().expect("matching prefixes");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
}

#[test]
fn conflicting_repeats_in_one_initial_do_not_seed_reassembly() {
    let hello = client_hello("blocked.example", 40);
    let middle = &hello[70..118];
    let mut conflicting = middle[..16].to_vec();
    conflicting[12] ^= 1;
    let rejected = udp_packet(
        QUIC_PORT,
        &initial_with_pn(&[(70, &middle[..8]), (70, middle), (70, &conflicting)], 1),
    );
    let (head, matching) = split_initial_pair_with_pn("blocked.example", 2);
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        vec![rejected, head, matching],
        FakePacketSink::new(),
    );
    pipeline.run_next().expect("conflicting frames");
    pipeline.run_next().expect("head with middle still missing");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    pipeline
        .run_next()
        .expect("matching middle completes prefix");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
}

#[test]
fn reassembly_converges_when_the_middle_arrives_first() {
    let (first, second) = split_initial_pair("blocked.example");
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        vec![second.clone(), first.clone()],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("middle first");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    pipeline
        .run_next()
        .expect("start last completes the prefix");

    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(pipeline.sink().sent().len(), 3);
}

#[test]
fn a_reassembled_domain_outside_the_allowlist_stays_direct() {
    let (first, second) = split_initial_pair("blocked.example");
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("other.example", 3, 2),
        vec![first, second],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("start");
    pipeline.run_next().expect("middle");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    // The name was assembled across datagrams even though the allowlist
    // rejected it, so the diagnostic still records the reassembly.
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
}

#[test]
fn reassembly_expires_after_its_ttl() {
    let (first, second) = split_initial_pair("blocked.example");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("blocked.example", 3, 2),
        FakePacketSource::new(vec![first, second]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("start");
    clock.advance(Duration::from_secs(3));
    pipeline.run_next().expect("middle after the TTL");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 2);
}

#[test]
fn a_retransmitted_initial_does_not_repeat_the_fake() {
    let packet = quic_capture("blocked.example");
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![packet.clone(), packet.clone()],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("first copy");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    pipeline.run_next().expect("retransmission");

    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        2,
        "the burst follows the packet number, not the datagram"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
    assert_eq!(
        pipeline.sink().sent().len(),
        4,
        "fake burst, original, original"
    );
}

#[test]
fn a_new_handshake_attempt_gets_its_own_fake_burst() {
    let hello = client_hello("blocked.example", 40);
    let first = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 1));
    let second = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 2));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![first, second],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("the first attempt is faked");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);

    pipeline.run_next().expect("the new attempt is faked too");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        4,
        "a fresh packet number is a new attempt, not a retransmission"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 2);
    assert_eq!(
        pipeline.sink().sent().len(),
        6,
        "two bursts and two originals"
    );
}

#[test]
fn a_new_attempt_after_sixty_seconds_is_faked_again() {
    let hello = client_hello("blocked.example", 40);
    let attempt = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 1));
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("blocked.example", 3, 2),
        FakePacketSource::new(vec![attempt.clone(), attempt]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("the first attempt is faked");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);

    clock.advance(Duration::from_secs(61));
    pipeline
        .run_next()
        .expect("the same packet number after the idle gap");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        4,
        "the idle gap forgets the faked packet number, so the flow starts clean"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
}

#[test]
fn a_conflicting_middle_repeat_does_not_reuse_the_reassembled_sni() {
    let (first, second) = split_initial_pair("blocked.example");
    let hello = client_hello("blocked.example", 40);
    let mut conflicting_bytes = hello[70..118].to_vec();
    conflicting_bytes[0] ^= 1;
    let conflicting = udp_packet(QUIC_PORT, &initial_with_pn(&[(70, &conflicting_bytes)], 2));
    let matching = udp_packet(QUIC_PORT, &initial_with_pn(&[(70, &hello[70..118])], 2));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        vec![
            first,
            second,
            conflicting.clone(),
            matching.clone(),
            matching,
        ],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("start");
    pipeline.run_next().expect("middle completes the prefix");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(
        pipeline.run_next().expect("conflicting middle"),
        PipelineStep::Forwarded(conflicting)
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);

    pipeline.run_next().expect("matching middle with fresh PN");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 2);
    pipeline
        .run_next()
        .expect("matching middle with repeated PN");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
}

#[test]
fn a_new_reassembled_attempt_gets_its_own_fake_burst() {
    let (first, second) = split_initial_pair_with_pn("blocked.example", 1);
    let (retry_first, retry_second) = split_initial_pair_with_pn("blocked.example", 2);
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![first, second, retry_first, retry_second],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("start");
    pipeline.run_next().expect("middle completes the prefix");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);

    pipeline.run_next().expect("the new attempt starts");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        4,
        "the buffered prefix answers the new packet number immediately"
    );

    pipeline
        .run_next()
        .expect("and its middle is a retransmission");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        4,
        "the faked packet number is the second attempt's, not the first's"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 4);
}

#[test]
fn a_refused_attempt_does_not_remember_its_packet_number() {
    // A live config swap can allow the domain while the client is still
    // retransmitting the same Initial. The refusal must not be remembered as a
    // faked packet number, or that retransmission would go direct without a
    // fake it never got.
    let hello = client_hello("blocked.example", 40);
    let attempt = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 1));
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("other.example", 3, 2),
        FakePacketSource::new(vec![attempt.clone(), attempt]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline
        .run_next()
        .expect("the refused attempt is forwarded");
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);

    pipeline.replace_config(quic_config("blocked.example", 3, 2));
    pipeline
        .run_next()
        .expect("the retransmission is now allowed");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        2,
        "a refusal is not a faked packet number"
    );
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
}

#[test]
fn a_refused_reassembled_attempt_does_not_remember_its_packet_number() {
    // Same swap as on the direct path, but the name arrives from the second
    // datagram, so the reassembly guard is the one that must stay silent.
    let (first, second) = split_initial_pair("blocked.example");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("other.example", 3, 2),
        FakePacketSource::new(vec![first, second.clone(), second]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("start");
    pipeline
        .run_next()
        .expect("the middle completes the prefix");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(
        metrics.counter(METRIC_UDP_FAIL_OPEN),
        2,
        "the start has no SNI yet, the middle is refused"
    );

    pipeline.replace_config(quic_config("blocked.example", 3, 2));
    pipeline
        .run_next()
        .expect("the retransmission is now allowed");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        2,
        "a refusal is not a faked packet number on the reassembled path"
    );
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(
        metrics.counter(METRIC_UDP_INITIAL),
        3,
        "two Initials before the swap and one after"
    );
}

#[test]
fn overlapping_fragments_still_form_the_prefix() {
    let hello = client_hello("blocked.example", 40);
    let packet = udp_packet(
        QUIC_PORT,
        &initial_with_fragments(&[(0, &hello[..70]), (60, &hello[60..])]),
    );
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![packet],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("overlapping fragments");

    // The single-datagram parser already merges overlaps, so the name is found
    // without the cross-datagram path.
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
}

#[test]
fn the_fragment_budget_is_enforced() {
    let hello = client_hello("blocked.example", 40);
    let chunk = 7usize;
    let fragments: Vec<(u64, &[u8])> = (0..hello.len())
        .step_by(chunk)
        .map(|start| {
            let end = (start + chunk).min(hello.len());
            (start as u64, &hello[start..end])
        })
        .collect();
    assert!(
        fragments.len() > 16,
        "fixture needs more than the fragment budget"
    );
    // The first datagram fills the buffer without completing the handshake;
    // the second one carries the SNI chunk but has no slot left.
    let head = udp_packet(QUIC_PORT, &initial_with_fragments(&fragments[..16]));
    let tail = udp_packet(QUIC_PORT, &initial_with_fragments(&fragments[16..]));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![head, tail],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("head fragments");
    pipeline.run_next().expect("tail fragments");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 2);
}

#[test]
fn a_retransmission_after_the_fragment_ttl_does_not_repeat_the_fake() {
    let packet = quic_capture("blocked.example");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("blocked.example", 3, 2),
        FakePacketSource::new(vec![packet.clone(), packet]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("first copy");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);

    // Longer than the fragment TTL but within the flow memory: the fake must
    // not be repeated on a delayed retransmission.
    clock.advance(Duration::from_secs(5));
    pipeline.run_next().expect("delayed retransmission");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
}

#[test]
fn the_flow_budget_is_observable_and_bounded() {
    let hello = client_hello("blocked.example", 40);
    let middle = initial_with_fragments(&[(70, &hello[70..118])]);
    let start = initial_with_fragments(&[(0, &hello[..70]), (118, &hello[118..])]);
    let mut packets = Vec::new();
    for index in 0..300u16 {
        packets.push(udp_packet_from(40_000 + index, QUIC_PORT, &middle));
    }
    for index in 0..300u16 {
        packets.push(udp_packet_from(40_000 + index, QUIC_PORT, &start));
    }
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 1),
        packets,
        FakePacketSink::new(),
    );

    for _ in 0..600 {
        pipeline.run_next().expect("budget datagrams");
    }

    // Only the MAX_QUIC_FLOWS flows that fit complete their prefix; the
    // rejected ones see a start with a hole and never fake.
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 256);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 256);
}

#[test]
fn the_byte_budget_is_enforced() {
    let hello = client_hello("blocked.example", 8_900);
    assert!(hello.len() > 8_192, "fixture exceeds the byte budget");
    let head = udp_packet(QUIC_PORT, &initial_with_fragments(&[(0, &hello[..5_000])]));
    let tail = udp_packet(
        QUIC_PORT,
        &initial_with_fragments(&[(5_000, &hello[5_000..])]),
    );
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![head, tail],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("head over budget");
    pipeline.run_next().expect("tail over budget");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 2);
}

#[test]
fn the_flow_memory_resets_after_sixty_seconds_of_idle() {
    let packet = quic_capture("blocked.example");
    let config = quic_config("blocked.example", 3, 2);
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(vec![packet.clone(), packet]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("first packet is processed");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);

    clock.advance(Duration::from_secs(61));
    pipeline.run_next().expect("second packet is processed");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 4);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);
}

#[test]
fn a_reassembled_flow_does_not_repeat_the_fake() {
    let (first, second) = split_initial_pair("blocked.example");
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![first, second.clone(), second],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("start");
    pipeline.run_next().expect("middle completes the prefix");
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    pipeline.run_next().expect("retransmitted middle");

    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        2,
        "the reassembled path keeps one fake per packet number"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 3);
}

#[test]
fn a_full_map_still_sends_the_direct_sni_fake() {
    let hello = client_hello("blocked.example", 40);
    let middle = initial_with_fragments(&[(70, &hello[70..118])]);
    let mut packets = Vec::new();
    for index in 0..256u16 {
        packets.push(udp_packet_from(40_000 + index, QUIC_PORT, &middle));
    }
    let direct = quic_capture("blocked.example");
    packets.push(direct);
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        packets,
        FakePacketSink::new(),
    );

    for _ in 0..257 {
        pipeline.run_next().expect("budget datagrams");
    }

    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 256);
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        2,
        "a full reassembly map must not cost the direct-SNI fake"
    );
}

#[test]
fn slots_are_reclaimed_after_the_flow_ttl() {
    let hello = client_hello("blocked.example", 40);
    let middle = initial_with_fragments(&[(70, &hello[70..118])]);
    let start = initial_with_fragments(&[(0, &hello[..70]), (118, &hello[118..])]);
    let mut packets = Vec::new();
    for index in 0..256u16 {
        packets.push(udp_packet_from(40_000 + index, QUIC_PORT, &middle));
    }
    // A new flow after the idle gap must find a freed slot and complete.
    packets.push(udp_packet_from(41_000, QUIC_PORT, &middle));
    packets.push(udp_packet_from(41_000, QUIC_PORT, &start));
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("blocked.example", 3, 1),
        FakePacketSource::new(packets),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    for _ in 0..256 {
        pipeline.run_next().expect("filler middles");
    }
    clock.advance(Duration::from_secs(61));
    pipeline.run_next().expect("new flow middle");
    pipeline.run_next().expect("new flow start");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
}

#[test]
fn fragments_survive_one_second_of_idle() {
    let (first, second) = split_initial_pair("blocked.example");
    let clock = FakeClock::new();
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        quic_config("blocked.example", 3, 1),
        FakePacketSource::new(vec![first, second]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    pipeline.run_next().expect("start");
    clock.advance(Duration::from_secs(1));
    pipeline.run_next().expect("middle within the fragment ttl");

    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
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

/// Decodes one IPv4 fragment and asserts that its header is independently valid.
fn fragment_header(bytes: &[u8]) -> (u16, u16, u8, u8) {
    assert_eq!(bytes[0] >> 4, 4, "fragment has an IPv4 header");
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    assert_eq!(header_len, 20, "fragments must not carry IP options");
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    assert_eq!(total_len, bytes.len(), "declared length matches the buffer");
    assert_eq!(
        sum16(&bytes[..header_len]),
        u16::MAX,
        "IPv4 header checksum verifies"
    );
    (
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
    )
}

/// Reassembles two fragments by their own offset and more-fragments fields.
fn reassemble_fragments(first: &[u8], second: &[u8]) -> Vec<u8> {
    let (_, first_flags, _, first_protocol) = fragment_header(first);
    let (_, second_flags, _, second_protocol) = fragment_header(second);
    assert_eq!(
        first_protocol, 17,
        "the first fragment keeps the UDP header"
    );
    assert_eq!(second_protocol, 17);
    assert_eq!(
        first_flags & 0x2000,
        0x2000,
        "the first fragment has MF set"
    );
    assert_eq!(
        first_flags & 0x1fff,
        0,
        "the first fragment starts at offset 0"
    );
    assert_eq!(
        second_flags & 0x2000,
        0,
        "the second fragment is the last one"
    );
    let first_payload = &first[20..];
    let second_payload = &second[20..];
    let offset = usize::from(second_flags & 0x1fff) * 8;
    assert_eq!(
        offset,
        first_payload.len(),
        "the offset continues exactly where the first fragment ends"
    );
    let mut restored = vec![0u8; offset + second_payload.len()];
    restored[..first_payload.len()].copy_from_slice(first_payload);
    restored[offset..].copy_from_slice(second_payload);
    restored
}

#[test]
fn fragmentation_replaces_the_initial_with_two_fragments() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 8),
        packet,
        FakePacketSink::new(),
    );

    assert!(
        matches!(
            pipeline.run_next().expect("fragmentation is applied"),
            PipelineStep::Injected(_)
        ),
        "two fragments replace the whole datagram"
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 3, "one fake and two fragments");
    assert!(sent[0].addr.impostor, "the fake stays an impostor packet");
    assert!(
        sent.iter().all(|packet| packet.bytes != original.bytes),
        "the whole original is never delivered"
    );
    assert!(!sent[1].addr.impostor, "fragments are real packets");
    assert!(!sent[2].addr.impostor);

    let (first_id, first_flags, first_ttl, _) = fragment_header(&sent[1].bytes);
    let (second_id, second_flags, second_ttl, _) = fragment_header(&sent[2].bytes);
    assert_ne!(first_id, 0, "the identification is non-zero");
    assert_eq!(
        first_id, second_id,
        "both fragments share the identification"
    );
    assert_eq!(
        first_flags & 0x4000,
        0,
        "the don't-fragment flag is cleared"
    );
    assert_eq!(second_flags & 0x4000, 0);
    assert_eq!(first_ttl, original.bytes[8]);
    assert_eq!(second_ttl, original.bytes[8]);
    assert_eq!(first_flags & 0x1fff, 0);
    assert_eq!(
        usize::from(second_flags & 0x1fff) * 8,
        16usize,
        "the second fragment starts after the UDP header and eight payload bytes"
    );
    assert_eq!(
        &sent[1].bytes[26..28],
        &original.bytes[26..28],
        "the UDP checksum is copied unchanged"
    );
    assert_eq!(
        &sent[1].bytes[28..36],
        &original.bytes[28..36],
        "the first fragment carries the first eight payload bytes"
    );
    assert_eq!(
        reassemble_fragments(&sent[1].bytes, &sent[2].bytes),
        original.bytes[20..].to_vec(),
        "the fragments reassemble into the captured transport bytes"
    );

    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 1);
    assert_eq!(metrics.counter(METRIC_DIRECT), 0);
}

#[test]
fn a_failed_split_delivers_the_whole_original_exactly_once() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    // The Initial payload is 1200 bytes, so 1400 cannot split it.
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 1400),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("a failed split falls back"),
        PipelineStep::Forwarded(original.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 2, "one fake and the whole original");
    assert_eq!(sent.iter().filter(|packet| **packet == original).count(), 1);
    assert_eq!(
        sent.last(),
        Some(&original),
        "the original is delivered unchanged and last"
    );
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
}

#[test]
fn a_rejected_second_fragment_is_not_retried_as_the_whole_original() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    // The fake is send #1, the first fragment #2, the second fragment #3.
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 8),
        packet,
        FakePacketSink::failing_after(2),
    );

    match pipeline.run_next() {
        Err(PipelineError::Sink { delivery, .. }) => {
            assert_eq!(
                delivery,
                SinkDelivery::Partial(1),
                "the first fragment was already delivered"
            );
        }
        other => panic!("expected a partial sink failure, got {other:?}"),
    }

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 2, "the fake and the first fragment went out");
    assert!(sent[0].addr.impostor);
    assert!(!sent[1].addr.impostor);
    assert!(
        sent.iter().all(|packet| packet.bytes != original.bytes),
        "the whole original is not retried after a partial delivery"
    );
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
}

#[test]
fn fragmentation_leaves_non_initial_udp_direct() {
    let packet = udp_packet(QUIC_PORT, &[0xde_u8; 1200]);
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 8),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("garbage UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn fragmentation_does_not_touch_tcp_traffic() {
    // IPv4/TCP SYN: 192.0.2.10:51515 -> 93.184.216.34:443, TTL 64.
    const TCP_SYN: [u8; 40] = [
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x30, 0xb7, 0xc0, 0x00, 0x02,
        0x0a, 0x5d, 0xb8, 0xd8, 0x22, 0xc9, 0x3b, 0x01, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00,
        0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0xad, 0xaf, 0x00, 0x00,
    ];
    let packet = PacketRecord::new(TCP_SYN.to_vec(), PacketAddr::outbound());
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 8),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("TCP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn a_rejected_first_fragment_delivers_the_whole_original() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("blocked.example", 8),
        packet,
        FakePacketSink::failing_after(1),
    );

    assert_eq!(
        pipeline
            .run_next()
            .expect("rejected first fragment falls back"),
        PipelineStep::Forwarded(original.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 2, "fake and whole original");
    assert!(sent[0].addr.impostor, "the fake was delivered");
    assert_eq!(
        sent[1], original,
        "the whole original is delivered unchanged"
    );
    assert_eq!(
        sent.iter().filter(|packet| **packet == original).count(),
        1,
        "original delivered exactly once"
    );

    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn a_not_allowed_initial_is_not_fragmented() {
    let packet = quic_capture("blocked.example");
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(
        fragmented_quic_config("other.example", 8),
        packet,
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("not-allowed UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 1, "only the original is delivered");
    assert_eq!(sent, &[original]);
    assert_eq!(
        sent.iter().filter(|packet| packet.addr.impostor).count(),
        0,
        "no fakes are sent"
    );

    assert_eq!(metrics.counter(METRIC_UDP_FRAGMENTED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_INJECTED), 0);
}

#[test]
fn voice_branch_sends_fakes_then_the_original_once() {
    let payload = voice_discovery();
    let packet = udp_packet(50_000, &payload);
    let original = packet.clone();
    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Fake,
            fake: None,
            allowlist: RuleCandidates::from_exact(BTreeMap::new()),
            fragment_bytes: 0,
            voice: Some(VoiceFakeProfile::new(3, 6).expect("voice profile")),
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    };
    let (mut pipeline, metrics) = pipeline_with(config, packet, FakePacketSink::new());

    assert_eq!(
        pipeline.run_next().expect("voice UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 7, "six fakes and one original");
    for fake in &sent[..6] {
        assert!(fake.addr.impostor, "fakes are impostor packets");
        let view = PacketView::parse(&fake.bytes, &fake.addr).expect("fake parses");
        assert_eq!(view.ttl(), 3);
        let udp = view.udp().expect("fake is UDP");
        assert_eq!(udp.header.dst_port, 50_000);
        assert_eq!(udp.payload.len(), 1200);
        assert_eq!(udp.payload[0] & 0xc0, 0xc0, "QUIC long header");
        assert_eq!(udp.payload[1..5], [0, 0, 0, 1], "QUIC v1 version");
    }
    assert_eq!(sent[6], original, "the original is last and unchanged");
    assert!(!sent[6].addr.impostor);

    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 6);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
}

#[test]
fn a_udp_port_outside_the_voice_ranges_stays_direct() {
    let packet = udp_packet(49_151, &voice_discovery());
    let original = packet.clone();
    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Fake,
            fake: None,
            allowlist: RuleCandidates::from_exact(BTreeMap::new()),
            fragment_bytes: 0,
            voice: Some(VoiceFakeProfile::new(3, 6).expect("voice profile")),
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    };
    let (mut pipeline, metrics) = pipeline_with(config, packet, FakePacketSink::new());

    assert_eq!(
        pipeline.run_next().expect("unrelated UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
}

/// Discord IP-discovery payload: type 1, length 0x46, which is what the
/// voice branch treats as the flow announcement.
fn voice_discovery() -> Vec<u8> {
    let mut payload = vec![0u8; 74];
    payload[1] = 0x01;
    payload[3] = 0x46;
    payload
}

fn voice_config() -> PipelineConfig {
    PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Fake,
            fake: None,
            allowlist: RuleCandidates::from_exact(BTreeMap::new()),
            fragment_bytes: 0,
            voice: Some(VoiceFakeProfile::new(3, 6).expect("voice profile")),
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    }
}

#[test]
fn a_failed_voice_fake_still_delivers_the_original_exactly_once() {
    let packet = udp_packet(50_000, &voice_discovery());
    let original = packet.clone();
    let (mut pipeline, metrics) =
        pipeline_with(voice_config(), packet, FakePacketSink::failing_after(0));

    assert_eq!(
        pipeline.run_next().expect("failed voice fake falls back"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(
        pipeline.sink().sent(),
        &[original],
        "the original is delivered once and no fake is kept"
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
}

#[test]
fn a_failure_after_two_voice_fakes_keeps_them_and_the_original() {
    let packet = udp_packet(50_000, &voice_discovery());
    let original = packet.clone();
    let (mut pipeline, metrics) =
        pipeline_with(voice_config(), packet, FakePacketSink::failing_after(2));

    pipeline.run_next().expect("second voice fake fails open");
    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 3, "two fakes, then the original");
    assert!(sent[0].addr.impostor);
    assert!(sent[1].addr.impostor);
    assert_eq!(sent[2], original);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
}

#[test]
fn a_media_payload_is_not_faked() {
    // RTP-like media: no Discord discovery header and no STUN cookie.
    let packet = udp_packet(50_000, &[0x80u8; 100]);
    let original = packet.clone();
    let (mut pipeline, metrics) = pipeline_with(voice_config(), packet, FakePacketSink::new());

    assert_eq!(
        pipeline.run_next().expect("media UDP is processed"),
        PipelineStep::Forwarded(original.clone())
    );
    assert_eq!(pipeline.sink().sent(), &[original]);
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        0,
        "only discovery/STUN datagrams earn a decoy prefix"
    );
    assert_eq!(
        metrics.counter(METRIC_UDP_FAIL_OPEN),
        0,
        "media is direct, not a fail-open case"
    );
    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
}

#[test]
fn voice_fake_copies_the_captured_ttl_and_identification() {
    let packet = udp_packet(50_000, &voice_discovery());
    let view = PacketView::parse(&packet.bytes, &packet.addr).expect("packet parses");
    assert_eq!(view.ipv4().expect("IPv4 header").identification, 0x1234);
    assert_eq!(view.ttl(), 64);

    let profile = VoiceFakeProfile::new(0, 1).expect("ttl 0 is valid");
    let fakes = adpi_strategies::voice_fake::fake_datagrams(&view, profile);
    assert_eq!(fakes.len(), 1, "one fake datagram per repeat");

    let fake = PacketView::parse(&fakes[0].bytes, &fakes[0].address).expect("fake parses");
    assert_eq!(fake.ttl(), 64, "ttl 0 keeps the captured TTL");
    assert_eq!(
        fake.ipv4().expect("IPv4 header").identification,
        0x1234,
        "the decoy reuses the captured identification"
    );
}

#[test]
fn quic_drop_mode_drops_allowlisted_initial_and_forwards_unlisted() {
    let mut exact = BTreeMap::new();
    exact.insert(domain("youtube.com"), vec![StrategyId::new("direct")]);
    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Drop,
            fake: None,
            allowlist: RuleCandidates::from_exact(exact),
            fragment_bytes: 0,
            voice: None,
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    };

    let allowed = quic_capture("youtube.com");
    let unlisted = quic_capture("example.com");
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new([allowed, unlisted.clone()]),
        FakePacketSink::new(),
        FakeClock::default(),
        FakeMetrics::default(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("drop step"),
        PipelineStep::Dropped
    );
    assert!(
        pipeline.sink().sent().is_empty(),
        "allowlisted QUIC Initial must be dropped"
    );

    assert!(
        matches!(
            pipeline.run_next().expect("unlisted step"),
            PipelineStep::Forwarded(_)
        ),
        "unlisted QUIC Initial must stay direct"
    );
    assert_eq!(
        pipeline.sink().sent().len(),
        1,
        "unlisted QUIC Initial must stay direct"
    );
    assert_eq!(pipeline.sink().sent()[0].bytes, unlisted.bytes);
}

#[test]
fn quic_icmp_unreachable_mode_injects_inbound_icmp_and_drops_allowlisted_initial() {
    let mut exact = BTreeMap::new();
    exact.insert(domain("youtube.com"), vec![StrategyId::new("direct")]);
    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::IcmpUnreachable,
            fake: None,
            allowlist: RuleCandidates::from_exact(exact),
            fragment_bytes: 0,
            voice: None,
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    };

    let allowed = quic_capture("youtube.com");
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new([allowed]),
        FakePacketSink::new(),
        FakeClock::default(),
        FakeMetrics::default(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("icmp step"),
        PipelineStep::Dropped
    );
    assert_eq!(
        pipeline.sink().sent().len(),
        1,
        "only synthetic inbound ICMP is sent"
    );
    let sent = &pipeline.sink().sent()[0];
    assert_eq!(sent.addr.direction, adpi_model::PacketDirection::Inbound);
    assert!(sent.addr.impostor);
    assert_eq!(sent.bytes[9], adpi_packet::IPPROTO_ICMP);
    assert_eq!(sent.bytes[20], adpi_packet::ICMP_TYPE_DEST_UNREACHABLE);
    assert_eq!(sent.bytes[21], adpi_packet::ICMP_CODE_PORT_UNREACHABLE);
}

#[test]
fn raknet_handshake_on_port_49152_triggers_fakes_while_game_data_passes_direct() {
    const RAKNET_OFFLINE_MAGIC: [u8; 16] = [
        0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56,
        0x78,
    ];
    let mut handshake_payload = vec![0u8; 64];
    handshake_payload[0] = 0x05;
    handshake_payload[1..17].copy_from_slice(&RAKNET_OFFLINE_MAGIC);
    handshake_payload[17] = 11;

    let handshake = udp_packet(49_152, &handshake_payload);
    let game_data = udp_packet(49_152, &[0x84u8; 100]);

    let (mut pipeline, metrics) = pipeline_with_packets(
        voice_config(),
        vec![handshake.clone(), game_data.clone()],
        FakePacketSink::new(),
    );

    assert_eq!(
        pipeline.run_next().expect("RakNet handshake is processed"),
        PipelineStep::Forwarded(handshake.clone())
    );
    assert_eq!(
        pipeline.run_next().expect("RakNet game data is processed"),
        PipelineStep::Forwarded(game_data.clone())
    );

    let sent = pipeline.sink().sent();
    assert_eq!(
        sent.len(),
        8,
        "six fakes + original handshake + direct game data"
    );
    for fake in &sent[..6] {
        assert!(fake.addr.impostor, "fakes are impostor packets");
        let view = PacketView::parse(&fake.bytes, &fake.addr).expect("fake parses");
        assert_eq!(view.ttl(), 3);
        let udp = view.udp().expect("fake is UDP");
        assert_eq!(udp.header.dst_port, 49_152);
        assert_eq!(udp.payload.len(), 1200);
        assert_eq!(udp.payload[0] & 0xc0, 0xc0, "QUIC long header");
        assert_eq!(udp.payload[1..5], [0, 0, 0, 1], "QUIC v1 version");
    }
    assert_eq!(sent[6], handshake, "handshake original follows the fakes");
    assert!(!sent[6].addr.impostor);
    assert_eq!(sent[7], game_data, "game data passes direct unchanged");
    assert!(!sent[7].addr.impostor);

    assert_eq!(metrics.counter(METRIC_UDP_CAPTURED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 6);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 2);
}

#[test]
fn same_flow_different_dcids_with_pn_zero_isolate_reassembly_and_dedup() {
    let dcid_a = [0x11; 8];
    let dcid_b = [0x22; 8];
    let dcid_retry_1 = [0x33; 8];
    let dcid_retry_2 = [0x44; 8];

    // Both names have the same length so byte offsets 0..70 / 70..118 / 118..
    // would splice into a valid ClientHello if CRYPTO buffers were shared.
    let other_hello = client_hello("other12.example", 40);
    let blocked_hello = client_hello("blocked.example", 40);
    assert_eq!(other_hello.len(), blocked_hello.len());

    let a_start_tail = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(
            &dcid_a,
            &[(0, &other_hello[..70]), (118, &other_hello[118..])],
            0,
        ),
    );
    let b_middle = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(&dcid_b, &[(70, &blocked_hello[70..118])], 0),
    );
    let a_middle = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(&dcid_a, &[(70, &other_hello[70..118])], 0),
    );
    let b_start_tail = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(
            &dcid_b,
            &[(0, &blocked_hello[..70]), (118, &blocked_hello[118..])],
            0,
        ),
    );
    let direct_1 = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(&dcid_retry_1, &[(0, &blocked_hello)], 0),
    );
    let direct_2 = udp_packet(
        QUIC_PORT,
        &initial_with_dcid_and_pn(&dcid_retry_2, &[(0, &blocked_hello)], 0),
    );
    let direct_1_retransmit = direct_1.clone();

    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![
            a_start_tail,
            b_middle,
            a_middle,
            b_start_tail,
            direct_1,
            direct_2,
            direct_1_retransmit,
        ],
        FakePacketSink::new(),
    );

    pipeline.run_next().expect("dcid_a start+tail");
    assert_eq!(metrics.counter(METRIC_UDP_NO_SNI), 1);
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);

    pipeline.run_next().expect("dcid_b middle");
    assert_eq!(
        metrics.counter(METRIC_UDP_NO_SNI),
        2,
        "fragments from different DCIDs on the same 5-tuple must not mix"
    );
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 0);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);

    pipeline
        .run_next()
        .expect("dcid_a middle completes other12");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_NOT_ALLOWED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);

    pipeline
        .run_next()
        .expect("dcid_b start+tail completes blocked");
    assert_eq!(metrics.counter(METRIC_UDP_REASSEMBLED), 2);
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);

    pipeline.run_next().expect("direct_1 with pn=0");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        4,
        "dcid_retry_1 with pn=0 must not be deduplicated by dcid_b"
    );
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 2);

    pipeline
        .run_next()
        .expect("direct_2 after Retry DCID change with pn=0");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        6,
        "a Retry DCID change with pn=0 gets its own fake burst"
    );
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 3);

    pipeline.run_next().expect("retransmission of direct_1");
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        6,
        "true retransmission with the same DCID and pn=0 is still deduplicated"
    );
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 7);
}

#[test]
fn first_fake_failure_does_not_deduplicate_retransmission() {
    let hello = client_hello("blocked.example", 40);
    let initial = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 0));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![initial.clone(), initial.clone()],
        FakePacketSink::failing_after(0),
    );

    assert_eq!(
        pipeline.run_next().expect("first send fails open"),
        PipelineStep::Forwarded(initial.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 0);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);

    assert_eq!(
        pipeline
            .run_next()
            .expect("retransmission retries fake burst after NoneSent"),
        PipelineStep::Forwarded(initial.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0], initial);
    assert!(sent[1].addr.impostor && sent[2].addr.impostor);
    assert_eq!(sent[3], initial);
}

#[test]
fn partial_fake_failure_records_dedup_and_forwards_original_fail_open() {
    let hello = client_hello("blocked.example", 40);
    let initial = udp_packet(QUIC_PORT, &initial_with_pn(&[(0, &hello)], 0));
    let (mut pipeline, metrics) = pipeline_with_packets(
        quic_config("blocked.example", 3, 2),
        vec![initial.clone(), initial.clone()],
        FakePacketSink::failing_after(1),
    );

    assert_eq!(
        pipeline.run_next().expect("second fake fails open"),
        PipelineStep::Forwarded(initial.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 1);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 0);

    assert_eq!(
        pipeline
            .run_next()
            .expect("retransmission after PartialSent stays direct"),
        PipelineStep::Forwarded(initial.clone())
    );
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        1,
        "at least one fake already reached the sink, so last_faked_pn is recorded"
    );
    assert_eq!(metrics.counter(METRIC_UDP_FAIL_OPEN), 2);
    assert_eq!(metrics.counter(METRIC_UDP_INITIAL), 2);

    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 3);
    assert!(sent[0].addr.impostor);
    assert_eq!(sent[1], initial);
    assert_eq!(sent[2], initial);
}

#[test]
fn udp_silence_emits_rate_limited_icmp_port_unreachable_and_resets_on_reply() {
    use adpi_core::decision::UdpSilenceConfig;
    use adpi_core::pipeline::METRIC_UDP_SILENCE_ICMP_SENT;
    use adpi_model::PacketDirection;

    let payload = vec![0u8; 64];
    let p1 = udp_packet(QUIC_PORT, &payload);
    let p2 = udp_packet(QUIC_PORT, &payload);
    let p3 = udp_packet(QUIC_PORT, &payload);
    let p4 = udp_packet(QUIC_PORT, &payload);

    let metrics = FakeMetrics::new();
    let clock = FakeClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![p1.clone(), p2.clone(), p3.clone(), p4.clone()]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_udp_silence(UdpSilenceConfig {
        threshold: Duration::from_secs(2),
        min_outbound_packets: 3,
        cooldown: Duration::from_secs(5),
        max_icmp_per_flow: 1,
    });

    // Packet 1 at t=0s: starts timer.
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(p1));
    // Packet 2 at t=1s: below threshold and min_outbound_packets.
    clock.advance(Duration::from_secs(1));
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(p2));
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 0);

    // Packet 3 at t=3s: meets threshold (>=2s) and min_outbound_packets (3) -> emits ICMP once.
    clock.advance(Duration::from_secs(2));
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(p3));
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 1);

    // Packet 4 at t=10s: capped by max_icmp_per_flow=1 -> no ICMP storm.
    clock.advance(Duration::from_secs(7));
    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Forwarded(p4));
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 1);

    let sent = pipeline.sink().sent();
    let icmp_packets: Vec<_> = sent
        .iter()
        .filter(|pkt| pkt.addr.direction == PacketDirection::Inbound && pkt.addr.impostor)
        .collect();
    assert_eq!(icmp_packets.len(), 1, "exactly one synthetic ICMP emitted");
    assert_eq!(icmp_packets[0].bytes[9], 1, "IPPROTO_ICMP");
    assert_eq!(icmp_packets[0].bytes[20], 3, "ICMP Destination Unreachable");
    assert_eq!(icmp_packets[0].bytes[21], 3, "ICMP Port Unreachable");
}

#[test]
fn udp_silence_resets_on_inbound_reply_and_enforces_cooldown() {
    use adpi_core::decision::UdpSilenceConfig;
    use adpi_core::pipeline::METRIC_UDP_SILENCE_ICMP_SENT;
    use adpi_model::PacketDirection;

    let payload = vec![0u8; 64];
    let out_pkt = udp_packet(QUIC_PORT, &payload);
    let mut in_bytes = out_pkt.bytes.as_slice().to_vec();
    let (src_ip, dst_ip) = (
        [in_bytes[12], in_bytes[13], in_bytes[14], in_bytes[15]],
        [in_bytes[16], in_bytes[17], in_bytes[18], in_bytes[19]],
    );
    in_bytes[12..16].copy_from_slice(&dst_ip);
    in_bytes[16..20].copy_from_slice(&src_ip);
    let (src_port, dst_port) = ([in_bytes[20], in_bytes[21]], [in_bytes[22], in_bytes[23]]);
    in_bytes[20..22].copy_from_slice(&dst_port);
    in_bytes[22..24].copy_from_slice(&src_port);
    let in_pkt = PacketRecord {
        addr: PacketAddr::new(PacketDirection::Inbound),
        bytes: std::sync::Arc::new(in_bytes),
    };

    let metrics = FakeMetrics::new();
    let clock = FakeClock::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![
            out_pkt.clone(),
            out_pkt.clone(),
            in_pkt.clone(),
            out_pkt.clone(),
            out_pkt.clone(),
            out_pkt.clone(),
            out_pkt.clone(),
            out_pkt.clone(),
        ]),
        FakePacketSink::new(),
        clock.clone(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_udp_silence(UdpSilenceConfig {
        threshold: Duration::from_secs(2),
        min_outbound_packets: 2,
        cooldown: Duration::from_secs(5),
        max_icmp_per_flow: 2,
    });

    // t=0s: out 1; t=1s: out 2 (below threshold).
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    // t=2s: inbound reply resets outbound count & silence timer.
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(in_pkt)
    );
    // t=3s: out 1 after reply -> no ICMP (count reset to 1, only 1s since reply).
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 0);
    // t=4s: out 2 after reply, 2s since last reply (t=2s) -> emits 1st ICMP.
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 1);
    // t=6s: only 2s elapsed (< 5s cooldown) -> suppressed.
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 1);
    // t=8s: only 4s elapsed (< 5s cooldown) -> suppressed.
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt.clone())
    );
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 1);
    // t=10s: 6s elapsed (>= 5s cooldown) -> emits 2nd ICMP (cap reached).
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(out_pkt)
    );
    assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 2);
}

#[test]
fn udp_silence_skips_voice_flows_and_fails_open_on_sink_error() {
    use adpi_core::decision::UdpSilenceConfig;
    use adpi_core::pipeline::METRIC_UDP_SILENCE_ICMP_SENT;

    // 1. Voice flow (Discord IP discovery) on port 443 must never trigger udp_silence ICMP.
    let voice_pkt = udp_packet(QUIC_PORT, &voice_discovery());
    let metrics_voice = FakeMetrics::new();
    let clock_voice = FakeClock::new();
    let mut voice_pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![voice_pkt.clone(), voice_pkt.clone()]),
        FakePacketSink::new(),
        clock_voice.clone(),
        metrics_voice.clone(),
        InMemoryResolver::new(),
    )
    .with_udp_silence(UdpSilenceConfig {
        threshold: Duration::from_secs(1),
        min_outbound_packets: 1,
        cooldown: Duration::from_secs(1),
        max_icmp_per_flow: 2,
    });
    assert_eq!(
        voice_pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(voice_pkt.clone())
    );
    clock_voice.advance(Duration::from_secs(5));
    assert_eq!(
        voice_pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(voice_pkt)
    );
    assert_eq!(metrics_voice.counter(METRIC_UDP_SILENCE_ICMP_SENT), 0);

    // 2. Sink error when injecting synthetic ICMP must fail open and forward the original.
    let payload = vec![0u8; 64];
    let p1 = udp_packet(QUIC_PORT, &payload);
    let p2 = udp_packet(QUIC_PORT, &payload);
    let metrics_err = FakeMetrics::new();
    let clock_err = FakeClock::new();
    let mut err_pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![p1.clone(), p2.clone()]),
        FakePacketSink::failing_after(1),
        clock_err.clone(),
        metrics_err.clone(),
        InMemoryResolver::new(),
    )
    .with_udp_silence(UdpSilenceConfig {
        threshold: Duration::from_secs(1),
        min_outbound_packets: 2,
        cooldown: Duration::from_secs(5),
        max_icmp_per_flow: 1,
    });
    assert_eq!(
        err_pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(p1)
    );
    clock_err.advance(Duration::from_secs(2));
    assert_eq!(
        err_pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(p2)
    );
    assert_eq!(metrics_err.counter(METRIC_UDP_SILENCE_ICMP_SENT), 0);
    assert_eq!(metrics_err.counter(METRIC_SINK_ERRORS), 1);
}

#[test]
fn udp_voice_pipeline_tracks_class_and_first_reply_metric() {
    use adpi_core::pipeline::{METRIC_UDP_CLASS_DISCORD_DISCOVERY, METRIC_UDP_VOICE_REPLY};
    use adpi_model::PacketDirection;

    let outbound = udp_packet(50_000, &voice_discovery());
    let mut inbound_bytes = outbound.bytes.as_slice().to_vec();
    // Swap IPv4 src/dst and UDP src/dst ports for the server reply.
    let (src_ip, dst_ip) = (
        [
            inbound_bytes[12],
            inbound_bytes[13],
            inbound_bytes[14],
            inbound_bytes[15],
        ],
        [
            inbound_bytes[16],
            inbound_bytes[17],
            inbound_bytes[18],
            inbound_bytes[19],
        ],
    );
    inbound_bytes[12..16].copy_from_slice(&dst_ip);
    inbound_bytes[16..20].copy_from_slice(&src_ip);
    let (src_port, dst_port) = (
        [inbound_bytes[20], inbound_bytes[21]],
        [inbound_bytes[22], inbound_bytes[23]],
    );
    inbound_bytes[20..22].copy_from_slice(&dst_port);
    inbound_bytes[22..24].copy_from_slice(&src_port);
    let inbound = PacketRecord {
        addr: PacketAddr::new(PacketDirection::Inbound),
        bytes: std::sync::Arc::new(inbound_bytes),
    };

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![outbound.clone(), inbound.clone(), inbound.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(outbound)
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(inbound.clone())
    );
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(inbound)
    );

    assert_eq!(metrics.counter(METRIC_UDP_CLASS_DISCORD_DISCOVERY), 1);
    assert_eq!(
        metrics.counter(METRIC_UDP_VOICE_REPLY),
        1,
        "only the first server reply increments the voice reply metric"
    );
}

fn initial_v2_with_dcid_and_pn(
    dcid: &[u8],
    fragments: &[(u64, &[u8])],
    packet_number: u64,
) -> Vec<u8> {
    use adpi_packet::quic::QUIC_VERSION_2;
    use adpi_packet::quic_crypto::quic_v2_initial_keys;

    assert!(dcid.len() <= 20);
    let (keys, _) = quic_v2_initial_keys(dcid);
    let packet_number_len = 4usize;

    let mut header = vec![0xd3];
    header.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // scid len
    header.push(0); // token len

    let mut frames = Vec::new();
    for (offset, data) in fragments {
        frames.push(0x06);
        write_varint(&mut frames, *offset as usize);
        write_varint(&mut frames, data.len());
        frames.extend_from_slice(data);
    }
    let overhead = header.len() + 2 + packet_number_len + 16;
    let datagram_len = (frames.len() + overhead).max(1200);
    let plaintext_len = datagram_len - overhead;
    frames.resize(plaintext_len, 0x00);

    write_varint(&mut header, packet_number_len + plaintext_len + 16);
    let packet_number_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes()[4..]);

    let nonce = quic_nonce(&keys.iv, packet_number);
    let sealed = aes128_gcm_seal(&keys.key, &nonce, &header, &frames);
    let mut packet = header;
    packet.extend_from_slice(&sealed);

    let sample: [u8; 16] = packet[packet_number_offset + 4..packet_number_offset + 20]
        .try_into()
        .expect("sample");
    let mask = aes128_header_protection_mask(&keys.hp, &sample);
    packet[0] ^= mask[0] & 0x0f;
    for (index, byte) in packet[packet_number_offset..packet_number_offset + packet_number_len]
        .iter_mut()
        .enumerate()
    {
        *byte ^= mask[1 + index];
    }
    packet
}

#[test]
fn quic_v2_per_domain_action_overrides_global_fake() {
    let mut exact = BTreeMap::new();
    exact.insert(domain("youtube.com"), vec![StrategyId::new("direct")]);
    exact.insert(domain("example.com"), vec![StrategyId::new("direct")]);
    let mut index = adpi_core::rules::RuleIndex::default();
    index.set_quic_action_exact(domain("youtube.com"), adpi_core::QuicAction::Drop);

    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Fake,
            fake: Some(QuicFakeProfile::new(domain(DECOY_HOST), 3, 1).expect("valid fake profile")),
            allowlist: RuleCandidates::new(exact, index),
            fragment_bytes: 0,
            voice: None,
            udplen_increment: None,
        }),
        ..PipelineConfig::default()
    };

    let yt_hello = client_hello("youtube.com", 0);
    let yt_initial = initial_v2_with_dcid_and_pn(&CONNECTION_ID, &[(0, &yt_hello)], 1);
    let ex_hello = client_hello("example.com", 0);
    let ex_initial = initial_v2_with_dcid_and_pn(&CONNECTION_ID, &[(0, &ex_hello)], 2);

    let yt_packet = udp_packet(QUIC_PORT, &yt_initial);
    let ex_packet = udp_packet(QUIC_PORT, &ex_initial);

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(vec![yt_packet, ex_packet.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    assert_eq!(pipeline.run_next().unwrap(), PipelineStep::Dropped);
    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(ex_packet)
    );
    assert_eq!(
        metrics.counter(METRIC_UDP_FAKE_SENT),
        1,
        "example.com inherits global fake action on QUIC v2"
    );
    assert_eq!(
        metrics.counter(METRIC_UDP_TRANSFORMED),
        1,
        "only example.com was transformed with fake"
    );
}

#[test]
fn voice_branch_applies_udplen_increment_and_fails_open() {
    let payload = voice_discovery();
    let packet = udp_packet(50_000, &payload);
    let orig_len = packet.bytes.len();
    let config = PipelineConfig {
        quic: Some(QuicPipelineConfig {
            action: adpi_core::QuicAction::Fake,
            fake: None,
            allowlist: RuleCandidates::from_exact(BTreeMap::new()),
            fragment_bytes: 0,
            voice: Some(VoiceFakeProfile::new(3, 2).expect("voice profile")),
            udplen_increment: Some(8),
        }),
        ..PipelineConfig::default()
    };

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(vec![packet]),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );

    match pipeline.run_next().unwrap() {
        PipelineStep::Forwarded(sent) => {
            assert_eq!(sent.bytes.len(), orig_len + 8);
        }
        other => panic!("expected padded Forwarded packet, got {other:?}"),
    }
    assert_eq!(metrics.counter(METRIC_UDP_FAKE_SENT), 2);
    assert_eq!(metrics.counter(METRIC_UDP_TRANSFORMED), 1);
}

#[test]
fn udplen_and_ipfrag_strategy_profiles_apply_and_fail_open() {
    use adpi_strategies::{IpFragProfile, Strategy, StrategyProfile, UdpLenProfile};

    let udplen_strategy = Strategy::new(
        StrategyId::new("udp_pad"),
        StrategyProfile::UdpLen(UdpLenProfile::new(8).expect("valid udplen")),
    );
    let packet = udp_packet(50_000, &voice_discovery());
    let view = PacketView::parse(&packet.bytes, &packet.addr).expect("valid view");
    let plan = udplen_strategy.apply(&view);
    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes.len(), packet.bytes.len() + 8);

    // Oversized MTU falls back to fail-open direct.
    let too_big_strategy = Strategy::new(
        StrategyId::new("udp_pad_big"),
        StrategyProfile::UdpLen(UdpLenProfile::with_max_mtu(8, 576).expect("valid udplen")),
    );
    let large_payload = vec![0u8; 600];
    let large_packet = udp_packet(50_000, &large_payload);
    let large_view =
        PacketView::parse(&large_packet.bytes, &large_packet.addr).expect("valid view");
    let fallback_plan = too_big_strategy.apply(&large_view);
    assert!(
        fallback_plan.outputs.is_empty() || fallback_plan.outputs[0].bytes == *large_packet.bytes
    );

    let ipfrag_strategy = Strategy::new(
        StrategyId::new("udp_frag"),
        StrategyProfile::IpFrag(IpFragProfile::new(None, Some(8), false).expect("valid ipfrag")),
    );
    let frag_plan = ipfrag_strategy.apply(&view);
    assert_eq!(frag_plan.outputs.len(), 2);
}
