use super::*;
use crate::resolver::InMemoryResolver;
use crate::testing::{FakeClock, FakeMetrics, FakePacketSink, FakePacketSource};
use adpi_model::{Decision, FlowKey, Protocol};
use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn longer_crypto_repeat_uses_only_remaining_budget_at_fragment_limit() {
    let mut entry = QuicReassembly::new(Duration::ZERO);
    for offset in 1..MAX_QUIC_FRAGMENTS as u64 {
        assert!(entry.insert(&QuicCryptoFragment {
            offset,
            data: vec![1],
        }));
    }
    let mut first = QuicCryptoFragment {
        offset: 0,
        data: vec![0; 2],
    };
    assert!(entry.insert(&first));
    assert!(!entry.insert(&first));
    first.data.pop();
    assert!(!entry.insert(&first));
    assert_eq!(entry.bytes, MAX_QUIC_FRAGMENTS + 1);
    assert!(!entry.insert(&QuicCryptoFragment {
        offset: MAX_QUIC_FRAGMENTS as u64,
        data: vec![1],
    }));

    let max_first_len = MAX_QUIC_CRYPTO_BYTES - (MAX_QUIC_FRAGMENTS - 1);
    first.data.resize(max_first_len, 0);
    first.data[0] = 1;
    assert!(!entry.insert(&first));
    first.data[0] = 0;
    assert!(entry.insert(&first));
    assert_eq!(entry.bytes, MAX_QUIC_CRYPTO_BYTES);
    assert_eq!(entry.prefix(), first.data);

    first.data.push(0);
    assert!(!entry.insert(&first));
    assert_eq!(entry.bytes, MAX_QUIC_CRYPTO_BYTES);
    assert_eq!(entry.prefix(), first.data[..max_first_len]);
}

#[derive(Default)]
struct RecordingController {
    events: RefCell<Vec<AuditEvent>>,
    completes: usize,
}

impl Controller for RecordingController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, event: &AuditEvent) {
        self.events.borrow_mut().push(event.clone());
    }

    fn complete_flow(&mut self, _flow: &FlowKey) {
        self.completes += 1;
    }
}

#[path = "../../../../tests/fixtures/generate.rs"]
#[allow(dead_code)]
pub(super) mod generate;

fn with_source_port(mut packet: PacketRecord, port: u16) -> PacketRecord {
    packet.bytes_mut()[20..22].copy_from_slice(&port.to_be_bytes());
    fix_ipv4_checksum(packet.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(packet.bytes_mut()).expect("TCP checksum");
    packet
}

fn handshake(packet: PacketRecord) -> (PacketRecord, PacketRecord) {
    let source_port = u16::from_be_bytes([packet.bytes[20], packet.bytes[21]]);
    let destination_port = u16::from_be_bytes([packet.bytes[22], packet.bytes[23]]);
    let seq = u32::from_be_bytes([
        packet.bytes[24],
        packet.bytes[25],
        packet.bytes[26],
        packet.bytes[27],
    ]);
    let mut syn = generate::tcp_packet(destination_port, seq.wrapping_sub(1), 0x02, b"");
    syn.bytes_mut()[20..22].copy_from_slice(&source_port.to_be_bytes());
    fix_ipv4_checksum(syn.bytes_mut()).expect("IPv4 checksum");
    fix_tcp_checksum(syn.bytes_mut()).expect("TCP checksum");
    (syn, packet)
}

fn tcp_payload_len(packet: &PacketRecord) -> usize {
    PacketView::parse(&packet.bytes, &packet.addr)
        .expect("output parses")
        .tcp_payload()
        .expect("output has a payload")
        .len()
}

fn inbound_packet(client_port: u16, server_port: u16, seq: u32, flags: u8) -> PacketRecord {
    let packet = generate::tcp_packet(server_port, seq, flags, b"");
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

fn key_with_client_port(port: u16) -> FlowKey {
    FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        port,
        TLS_PORT,
        Protocol::Tcp,
    )
}

fn partial_tls_payload(record_len: u16, captured: usize) -> Vec<u8> {
    let mut payload = vec![0x16, 0x03, 0x01];
    payload.extend_from_slice(&record_len.to_be_bytes());
    payload.push(0x01);
    let handshake_len = record_len - 4;
    payload.extend_from_slice(&[0, (handshake_len >> 8) as u8, handshake_len as u8]);
    payload.resize(captured, 0);
    payload
}

type TestPipeline = Pipeline<
    FakePacketSource,
    FakePacketSink,
    FakeClock,
    FakeMetrics,
    InMemoryResolver,
    DirectController,
>;

fn empty_pipeline() -> TestPipeline {
    Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
}

fn seed_hold(
    pipeline: &mut TestPipeline,
    flow: FlowKey,
    packet: &PacketRecord,
    payload: &[u8],
    started: Duration,
) {
    let mut state = SegmentedClientHello::new(2, Duration::ZERO, started);
    state.start_hold(packet, payload, 0x18, started);
    pipeline.segmented_client_hellos.insert(flow, state);
    pipeline.track_hold(flow, started);
}

/// Собирает удержание из готовых кусков payload и возвращает их пакеты.
///
/// Первый кусок приходит без пакета, как в `begin_hold`; остальные — с
/// непрерывным seq. Флаги задаются по сегментам: на реальном захвате PSH
/// стоит только на последнем. Последний кусок обязан завершить первую
/// TLS-запись.
fn seed_reassembly(
    pipeline: &mut TestPipeline,
    flow: FlowKey,
    origin: u32,
    parts: &[&[u8]],
    flags: &[u8],
) -> Vec<PacketRecord> {
    assert_eq!(parts.len(), flags.len(), "one flag set per captured part");
    let mut state = SegmentedClientHello::new(origin, Duration::ZERO, Duration::ZERO);
    let mut packets = Vec::new();
    let mut seq = origin;
    for (index, part) in parts.iter().enumerate() {
        let packet = generate::tcp_packet(TLS_PORT, seq, flags[index], part);
        if index == 0 {
            let _ = state.observe(None, seq, part, flags[index], Duration::ZERO);
            state.start_hold(&packet, part, flags[index], Duration::ZERO);
        } else {
            let observed = state.observe(Some(&packet), seq, part, flags[index], Duration::ZERO);
            if index + 1 == parts.len() {
                assert_eq!(
                    observed,
                    SegmentedObserve::Complete,
                    "the last part must complete the first record"
                );
            } else {
                assert_eq!(
                    observed,
                    SegmentedObserve::Held,
                    "an intermediate part only extends the record"
                );
            }
        }
        seq = seq.wrapping_add(u32::try_from(part.len()).expect("part fits in u32"));
        packets.push(packet);
    }
    pipeline.segmented_client_hellos.insert(flow, state);
    packets
}

/// Возвращает (seq, payload, flags, header_len) каждого выпущенного сегмента.
fn release_segments(plan: &TransformPlan) -> Vec<(u32, Vec<u8>, u8, usize)> {
    plan.outputs
        .iter()
        .map(|output| {
            let view = PacketView::parse(&output.bytes, &output.address).expect("release parses");
            let tcp = view.tcp().expect("release is a TCP segment");
            (
                tcp.header.seq,
                tcp.payload.to_vec(),
                tcp.header.flags,
                usize::from(tcp.header.header_len),
            )
        })
        .collect()
}

#[test]
fn fake_profile_reassembled_client_hello_emits_fakes_and_split() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let cut = hello.len() / 2;
    let flow = key_with_client_port(40_001);
    let mut pipeline = empty_pipeline();
    let packets = seed_reassembly(
        &mut pipeline,
        flow,
        2,
        &[&hello[..cut], &hello[cut..]],
        &[0x10, 0x18],
    );

    for split_at in [0_usize, 40] {
        let repeats = 3_u8;
        let strategy = Strategy::fake_tls_full(
            StrategyId::new("fake"),
            adpi_model::DomainName::parse("decoy.example").expect("valid fake domain"),
            3,
            repeats,
            0,
            split_at,
        )
        .expect("valid fake TLS profile");
        let (plan, tail_bytes) = pipeline
            .held_release_plan(&flow, &strategy, DEFAULT_MSS)
            .expect("fake plan is available for a reassembled ClientHello");
        assert_eq!(tail_bytes, 0, "this reassembly has no tail");
        assert_eq!(
            plan.original.bytes(),
            packets[0].bytes(),
            "plan.original stays the first held segment"
        );
        assert_eq!(plan.fake_packets.len(), usize::from(repeats));
        for fake in &plan.fake_packets {
            assert!(fake.impostor, "fakes keep the impostor mark");
            assert_eq!(fake.kind, OutPacketKind::Fake);
            let view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
            let tcp = view.tcp().expect("fake is a TCP segment");
            adpi_packet::client_hello_info(tcp.payload).expect("fake is a ClientHello");
            let behind = u32::try_from(tcp.payload.len()).expect("fake length") + 1;
            assert_eq!(
                tcp.header.seq,
                2_u32.wrapping_sub(behind),
                "the fake stays the same distance below origin as on one segment"
            );
        }

        let segments = release_segments(&plan);
        let wire: Vec<u8> = segments
            .iter()
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        assert_eq!(wire, hello, "the real ClientHello is unchanged");
        assert_eq!(segments[0].0, 2, "released outputs start at origin");
        if split_at == 0 {
            assert_eq!(segments.len(), 1, "no split was requested");
            assert_eq!(
                segments[0].2 & TCP_FLAG_PSH,
                TCP_FLAG_PSH,
                "PSH comes from the last captured segment"
            );
        } else {
            assert_eq!(segments.len(), 2);
            assert_eq!(segments[0].1.len(), 5 + split_at);
            assert_eq!(
                segments[1].0,
                2 + u32::try_from(5 + split_at).expect("split offset fits")
            );
            assert_eq!(
                segments[0].2, 0x10,
                "flags come from the captured segment, not the synthetic packet"
            );
            assert_eq!(
                segments[0].2 & TCP_FLAG_PSH,
                0,
                "PSH is cleared on non-final pieces"
            );
            assert_eq!(segments[1].2, 0x18, "the final piece carries the PSH");
        }
    }
}

#[test]
fn reassembled_tail_is_released_unchanged_after_the_record() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let record_len = hello.len();
    let tail = [0x17_u8, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let cut = record_len - 12;
    let mut second = hello[cut..].to_vec();
    second.extend_from_slice(&tail);
    let flow = key_with_client_port(40_002);
    let mut pipeline = empty_pipeline();
    let packets = seed_reassembly(
        &mut pipeline,
        flow,
        7,
        &[&hello[..cut], &second],
        &[0x10, 0x18],
    );

    let strategy = Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile");
    let (plan, tail_bytes) = pipeline
        .held_release_plan(&flow, &strategy, DEFAULT_MSS)
        .expect("split plan with a tail");
    assert_eq!(tail_bytes, tail.len(), "the plan carries the tail length");
    let parts = release_segments(&plan);
    assert_eq!(parts.len(), 3, "two pieces of the record plus the tail");
    assert_eq!(
        [parts[0].1.as_slice(), parts[1].1.as_slice()].concat(),
        hello,
        "split pieces equal the captured first record"
    );
    assert_eq!(
        parts[2].1,
        tail.to_vec(),
        "the tail is byte-identical and is not split by the profile"
    );
    assert_eq!(
        parts[2].0,
        7 + u32::try_from(record_len).expect("record length fits"),
        "the tail starts right after the first record"
    );
    assert_eq!(
        parts[1].2, 0x10,
        "the last record piece loses PSH when a tail follows"
    );
    assert_eq!(parts[1].2 & TCP_FLAG_PSH, 0);
    assert_eq!(
        parts[2].2, 0x18,
        "PSH stays only on the tail, the last emitted piece"
    );
    let tail_view =
        PacketView::parse(&plan.outputs[2].bytes, &plan.outputs[2].address).expect("tail parses");
    let tail_tcp = tail_view.tcp().expect("tail is TCP");
    let last = PacketView::parse(&packets[1].bytes, &packets[1].addr).expect("captured part");
    assert_eq!(
        tail_tcp.header.flags,
        last.tcp().expect("captured segment").header.flags,
        "the tail copies the last captured segment flags"
    );
    assert_eq!(
        usize::from(tail_tcp.header.header_len),
        TCP_MIN_HEADER_LEN,
        "options stay on the first split output only"
    );
}

#[test]
fn split_only_release_rebuilds_each_piece_from_its_captured_segment() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    assert!(hello.len() > 60);
    let cuts = [20_usize, 50];
    let parts = [
        hello[..cuts[0]].to_vec(),
        hello[cuts[0]..cuts[1]].to_vec(),
        hello[cuts[1]..].to_vec(),
    ];
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let flags = [0x10_u8, 0x10, 0x18];
    let flow = key_with_client_port(40_003);
    let mut pipeline = empty_pipeline();
    seed_reassembly(&mut pipeline, flow, 11, &slices, &flags);

    let strategies = [
        Strategy::tcp_split(StrategyId::new("tcp"), 30).expect("tcp split"),
        Strategy::tls_record_split(StrategyId::new("tls"), 24).expect("tls split"),
        Strategy::tls_record_split_positions(
            StrategyId::new("positions"),
            vec![adpi_strategies::TlsSplitPosition::MID_SLD],
        )
        .expect("semantic split"),
    ];
    for strategy in strategies {
        let (plan, tail_bytes) = pipeline
            .held_release_plan(&flow, &strategy, DEFAULT_MSS)
            .expect("split plan");
        assert_eq!(tail_bytes, 0, "this reassembly has no tail");
        let segments = release_segments(&plan);
        let wire: Vec<u8> = segments
            .iter()
            .flat_map(|(_, payload, _, _)| payload.clone())
            .collect();
        assert_eq!(wire, hello, "the record is released byte for byte");
        let mut position = 0_usize;
        for (index, (seq, payload, piece_flags, header_len)) in segments.iter().enumerate() {
            assert_eq!(
                usize::try_from(seq.wrapping_sub(11)).expect("offset"),
                position,
                "sequence follows the captured stream"
            );
            assert_eq!(
                payload.as_slice(),
                &hello[position..position + payload.len()]
            );
            let source = cuts.iter().filter(|cut| position >= **cut).count();
            let mut expected = flags[source] & !TCP_FLAG_PSH;
            if index + 1 == segments.len() && flags[2] & TCP_FLAG_PSH != 0 {
                expected |= TCP_FLAG_PSH;
            }
            assert_eq!(
                *piece_flags, expected,
                "piece {index} takes flags from the captured segment holding its first byte"
            );
            assert_eq!(*header_len, 20, "the fixture carries no TCP options");
            position += payload.len();
        }
        assert_eq!(position, hello.len());
        assert_eq!(
            segments.last().expect("non-empty plan").2 & TCP_FLAG_PSH,
            TCP_FLAG_PSH,
            "only the final piece carries PSH"
        );
    }
}

#[test]
fn tail_longer_than_mss_is_segmented_with_contiguous_bytes_and_sequence() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let record_len = hello.len();
    let mut long_tail: Vec<u8> = (0..=255_u8).map(|byte| byte ^ 0x5a).collect();
    long_tail.extend_from_slice(&[0x11, 0x22, 0x33]);
    let cut = record_len - 10;
    let mut second = hello[cut..].to_vec();
    second.extend_from_slice(&long_tail);
    let flow = key_with_client_port(40_005);
    let mut pipeline = empty_pipeline();
    seed_reassembly(
        &mut pipeline,
        flow,
        3,
        &[&hello[..cut], &second],
        &[0x10, 0x18],
    );

    let strategy = Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile");
    let (plan, tail_bytes) = pipeline
        .held_release_plan(&flow, &strategy, DEFAULT_MSS)
        .expect("split plan with a long tail");
    assert_eq!(tail_bytes, long_tail.len());
    // Тот же шаг MSS, что и в pipeline: длинный хвост режется штатно.
    let limited = limit_plan(plan, 64).expect("the tail fits the MSS plan cap");
    let segments = release_segments(&limited);
    let wire: Vec<u8> = segments
        .iter()
        .flat_map(|(_, payload, _, _)| payload.clone())
        .collect();
    let expected = [hello.clone(), long_tail.clone()].concat();
    assert_eq!(wire, expected, "MSS segmentation keeps every byte in order");
    for (_, payload, _, _) in &segments {
        assert!(payload.len() <= 64, "every released piece fits the MSS");
    }
    for window in segments.windows(2) {
        assert_eq!(
            window[1].0,
            window[0]
                .0
                .wrapping_add(u32::try_from(window[0].1.len()).expect("length fits")),
            "sequence numbers stay contiguous"
        );
    }
    let tail_start = 3 + u32::try_from(record_len).expect("record length fits");
    let record_wire: Vec<u8> = segments
        .iter()
        .filter(|(seq, ..)| *seq < tail_start)
        .flat_map(|(_, payload, _, _)| payload.clone())
        .collect();
    assert_eq!(record_wire, hello);
    let tail_wire: Vec<u8> = segments
        .iter()
        .filter(|(seq, ..)| *seq >= tail_start)
        .flat_map(|(_, payload, _, _)| payload.clone())
        .collect();
    assert_eq!(tail_wire, long_tail);
    assert!(
        segments
            .windows(2)
            .all(|window| window[0].2 & TCP_FLAG_PSH == 0),
        "PSH stays only on the last emitted piece"
    );
    assert_eq!(
        segments.last().expect("non-empty plan").2 & TCP_FLAG_PSH,
        TCP_FLAG_PSH
    );
}

#[test]
fn composite_fake_and_split_reassembled_client_hello_has_both_steps() {
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let cut = hello.len() / 2;
    let flow = key_with_client_port(40_004);
    let mut pipeline = empty_pipeline();
    seed_reassembly(
        &mut pipeline,
        flow,
        21,
        &[&hello[..cut], &hello[cut..]],
        &[0x10, 0x18],
    );

    let fake = adpi_strategies::FakeTlsProfile::with_split(
        adpi_model::DomainName::parse("decoy.example").expect("valid fake domain"),
        3,
        2,
        0,
        0,
    )
    .expect("fake step");
    let split = adpi_strategies::TlsRecordSplitProfile::new(24).expect("valid split profile");
    let composite =
        adpi_strategies::CompositeProfile::new(Some(fake), Some(split)).expect("composite profile");
    let strategy = Strategy::new(
        StrategyId::new("composite"),
        StrategyProfile::Composite(composite),
    );

    let (plan, tail_bytes) = pipeline
        .held_release_plan(&flow, &strategy, DEFAULT_MSS)
        .expect("composite plan");
    assert_eq!(tail_bytes, 0, "this reassembly has no tail");
    assert_eq!(plan.fake_packets.len(), 2);
    assert!(plan.fake_packets.iter().all(|fake| fake.impostor));
    let parts = release_segments(&plan);
    assert_eq!(parts.len(), 2, "the split step still fragments the record");
    let wire: Vec<u8> = parts
        .iter()
        .flat_map(|(_, payload, _, _)| payload.clone())
        .collect();
    assert_eq!(wire, hello);
    assert_eq!(
        parts[0].2, 0x10,
        "piece flags come from the captured segments"
    );
    assert_eq!(parts[1].2, 0x18, "PSH stays on the final piece");
}

/// Builds a TLS 1.3 ClientHello larger than 1460 bytes containing SNI,
/// supported_versions (TLS 1.3), an `X25519MLKEM768` (0x11ec) key_share, and
/// a GREASE ECH (0xfe0d) extension.
fn mlkem_grease_ech_client_hello(sni: &str) -> Vec<u8> {
    let mut extensions = Vec::new();

    // server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(
        &u16::try_from(sni_ext_len)
            .expect("sni ext len")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(
        &u16::try_from(sni_entry_len)
            .expect("sni list len")
            .to_be_bytes(),
    );
    extensions.push(0x00); // host_name
    extensions.extend_from_slice(
        &u16::try_from(sni_bytes.len())
            .expect("sni len")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(sni_bytes);

    // supported_versions (0x002b): TLS 1.3 (0x0304)
    extensions.extend_from_slice(&0x002b_u16.to_be_bytes());
    extensions.extend_from_slice(&3_u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304_u16.to_be_bytes());

    // key_share (0x0033): X25519MLKEM768 (0x11ec) = 1184 (ML-KEM-768) + 32 (X25519) = 1216 bytes
    let key_exchange_len = 1216_usize;
    let entry_len = 2 + 2 + key_exchange_len;
    let key_share_ext_len = 2 + entry_len;
    extensions.extend_from_slice(&0x0033_u16.to_be_bytes());
    extensions.extend_from_slice(
        &u16::try_from(key_share_ext_len)
            .expect("key_share ext len")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(
        &u16::try_from(entry_len)
            .expect("key_share list len")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(&0x11ec_u16.to_be_bytes());
    extensions.extend_from_slice(
        &u16::try_from(key_exchange_len)
            .expect("key_exchange len")
            .to_be_bytes(),
    );
    extensions.resize(extensions.len() + key_exchange_len, 0x42);

    // GREASE ECH (0xfe0d): outer ClientHello
    let ech_enc = [0xaa_u8; 32];
    let ech_payload = [0x55_u8; 224];
    let ech_ext_len = 1 + 4 + 1 + 2 + ech_enc.len() + 2 + ech_payload.len();
    extensions.extend_from_slice(&0xfe0d_u16.to_be_bytes());
    extensions.extend_from_slice(
        &u16::try_from(ech_ext_len)
            .expect("ech ext len")
            .to_be_bytes(),
    );
    extensions.push(0x00); // outer
    extensions.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256 / AES-128-GCM
    extensions.push(0x7f); // config_id
    extensions.extend_from_slice(&u16::try_from(ech_enc.len()).expect("enc len").to_be_bytes());
    extensions.extend_from_slice(&ech_enc);
    extensions.extend_from_slice(
        &u16::try_from(ech_payload.len())
            .expect("payload len")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(&ech_payload);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303_u16.to_be_bytes()); // legacy_version
    body.extend_from_slice(&[0x11_u8; 32]); // random
    body.push(0); // legacy_session_id len
    body.extend_from_slice(&4_u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    body.push(1); // compression_methods len
    body.push(0); // null compression
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("exts len")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let body_len = body.len();
    handshake.push(u8::try_from((body_len >> 16) & 0xff).expect("hs len hi"));
    handshake.push(u8::try_from((body_len >> 8) & 0xff).expect("hs len mid"));
    handshake.push(u8::try_from(body_len & 0xff).expect("hs len lo"));
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(
        &u16::try_from(handshake.len())
            .expect("record len")
            .to_be_bytes(),
    );
    record.extend_from_slice(&handshake);
    record
}

fn assert_packet_checksums(bytes: &[u8], addr: &PacketAddr, expect_bad_tcp_checksum: bool) {
    let view = PacketView::parse(bytes, addr).expect("emitted packet parses");
    let ipv4 = view.ipv4();
    assert_eq!(
        usize::from(ipv4.total_len),
        bytes.len(),
        "IPv4 total_len must match buffer length"
    );
    let expected_ip = adpi_packet::ipv4_header_checksum(bytes).expect("ipv4 checksum");
    assert_eq!(
        u16::from_be_bytes([bytes[10], bytes[11]]),
        expected_ip,
        "IPv4 header checksum must be valid"
    );
    let tcp_offset = usize::from(ipv4.header_len);
    let actual_tcp = u16::from_be_bytes([bytes[tcp_offset + 16], bytes[tcp_offset + 17]]);
    let expected_tcp = adpi_packet::tcp_checksum(bytes).expect("tcp checksum");
    if expect_bad_tcp_checksum {
        assert_ne!(
            actual_tcp, expected_tcp,
            "badsum fake must corrupt TCP checksum"
        );
    } else {
        assert_eq!(actual_tcp, expected_tcp, "TCP checksum must be valid");
    }
}

fn has_tcp_md5_option(options: &[u8]) -> bool {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let Some(&len) = options.get(i + 1) else {
                    return false;
                };
                if len < 2 {
                    return false;
                }
                if kind == 19 && len == 18 && i + usize::from(len) <= options.len() {
                    return true;
                }
                i += usize::from(len);
            }
        }
    }
    false
}

#[test]
fn mlkem_grease_ech_segmented_client_hello_all_composite_profiles() {
    use adpi_strategies::{
        ApplyContext, AutoTtl, CompositeProfile, FakeClientHelloTemplate, FakeTlsOptions,
        FakeTlsProfile, TlsRecordSplitProfile, TlsSplitPosition,
    };

    let hello = mlkem_grease_ech_client_hello(generate::ALLOWED_HOST);
    assert!(
        hello.len() > 1460,
        "ML-KEM + GREASE ECH ClientHello must exceed single-MSS segment: len={}",
        hello.len()
    );
    let first_cut = 1400_usize;
    assert!(first_cut <= 1460);
    assert!(hello.len() - first_cut <= 1460);

    let info = adpi_packet::client_hello_info(&hello).expect("ClientHello parses");
    let extracted_sni = std::str::from_utf8(
        &hello[info.host_name_offset..info.host_name_offset + info.host_name_len],
    )
    .expect("utf8 SNI");
    assert_eq!(
        extracted_sni,
        generate::ALLOWED_HOST,
        "SNI must be extracted from full ML-KEM + GREASE ECH ClientHello"
    );

    let fake_host = adpi_model::DomainName::parse("www.google.com").expect("valid fake domain");
    let base_fake = || FakeTlsOptions {
        sni: fake_host.clone(),
        ttl: 8,
        repeats: 2,
        seq_offset: 1000,
        split_at: 0,
        split_positions: Vec::new(),
        disorder: false,
        seqovl: 0,
        rnd: false,
        dupsid: false,
        rndsni: Vec::new(),
        tcp_md5: false,
        tcp_ts_up: false,
        ack_offset: 0,
        ip_id_zero: false,
        badsum: false,
        auto_ttl: None,
        tcp_ts_offset: 0,
        tcp_seq_offset: None,
        tcp_flags_unset_ack: false,
        template: FakeClientHelloTemplate::default(),
    };
    let sni_midsld_split = |disorder: bool| {
        TlsRecordSplitProfile::with_positions(vec![
            TlsSplitPosition::SNI,
            TlsSplitPosition::MID_SLD,
        ])
        .expect("valid positions")
        .with_desync(disorder, 0)
        .expect("valid desync")
    };

    let profiles: Vec<(&str, Strategy, bool, bool, bool)> = vec![
        (
            "tls_fake_sni",
            Strategy::new(
                StrategyId::new("tls_fake_sni"),
                StrategyProfile::Composite(
                    CompositeProfile::new(
                        Some(FakeTlsProfile::with_options(base_fake()).expect("fake")),
                        Some(TlsRecordSplitProfile::new(1).expect("split")),
                    )
                    .expect("composite"),
                ),
            ),
            true,
            false,
            false,
        ),
        (
            "tls_multidisorder",
            Strategy::new(
                StrategyId::new("tls_multidisorder"),
                StrategyProfile::Composite(
                    CompositeProfile::new(None, Some(sni_midsld_split(true))).expect("composite"),
                ),
            ),
            false,
            false,
            true,
        ),
        (
            "tls_fake_badsum",
            Strategy::new(
                StrategyId::new("tls_fake_badsum"),
                StrategyProfile::Composite(
                    CompositeProfile::new(
                        Some(
                            FakeTlsProfile::with_options(FakeTlsOptions {
                                badsum: true,
                                ..base_fake()
                            })
                            .expect("fake"),
                        ),
                        Some(sni_midsld_split(false)),
                    )
                    .expect("composite"),
                ),
            ),
            true,
            true,
            false,
        ),
        (
            "tls_fake_md5",
            Strategy::new(
                StrategyId::new("tls_fake_md5"),
                StrategyProfile::Composite(
                    CompositeProfile::new(
                        Some(
                            FakeTlsProfile::with_options(FakeTlsOptions {
                                tcp_md5: true,
                                ..base_fake()
                            })
                            .expect("fake"),
                        ),
                        Some(sni_midsld_split(false)),
                    )
                    .expect("composite"),
                ),
            ),
            true,
            false,
            false,
        ),
        (
            "tls_split_wssize",
            Strategy::new(
                StrategyId::new("tls_split_wssize"),
                StrategyProfile::Composite(
                    CompositeProfile::new(None, Some(sni_midsld_split(true))).expect("composite"),
                ),
            )
            .with_window_size(Some(2)),
            false,
            false,
            true,
        ),
        (
            "tls_fake_autottl",
            Strategy::new(
                StrategyId::new("tls_fake_autottl"),
                StrategyProfile::Composite(
                    CompositeProfile::new(
                        Some(
                            FakeTlsProfile::with_options(FakeTlsOptions {
                                auto_ttl: Some(AutoTtl {
                                    delta: 2,
                                    min: 2,
                                    max: 12,
                                }),
                                ..base_fake()
                            })
                            .expect("fake"),
                        ),
                        Some(sni_midsld_split(false)),
                    )
                    .expect("composite"),
                ),
            ),
            true,
            false,
            false,
        ),
    ];

    let origin = 100_u32;
    let ctx = ApplyContext {
        server_hops: Some(12),
        injector_hops: None,
    };

    for (index, (name, strategy, expect_fakes, expect_badsum, expect_disorder)) in
        profiles.into_iter().enumerate()
    {
        let port = 42_000_u16 + u16::try_from(index).expect("index fits u16");
        let flow = key_with_client_port(port);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            origin,
            &[&hello[..first_cut], &hello[first_cut..]],
            &[0x10, 0x18],
        );

        let (plan, tail_bytes) = pipeline
            .held_release_plan_with_context(&flow, &strategy, DEFAULT_MSS, ctx)
            .unwrap_or_else(|| panic!("{name}: expected release plan"));
        assert_eq!(tail_bytes, 0, "{name}: no tail expected");

        if expect_fakes {
            assert_eq!(plan.fake_packets.len(), 2, "{name}: expected 2 fakes");
            for fake in &plan.fake_packets {
                assert!(fake.impostor, "{name}: fake must be marked impostor");
                assert_eq!(fake.kind, OutPacketKind::Fake, "{name}: fake kind");
                assert_packet_checksums(&fake.bytes, &fake.address, expect_badsum);
                if name == "tls_fake_autottl" {
                    let fake_view =
                        PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
                    assert_eq!(
                        fake_view.ipv4().ttl,
                        10,
                        "{name}: auto_ttl(12, delta=2) == 10 (distinct from base ttl=8)"
                    );
                }
                if name == "tls_fake_md5" {
                    let fake_view =
                        PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
                    let tcp_start = usize::from(fake_view.ipv4().header_len);
                    let tcp_header_len =
                        usize::from(fake_view.tcp().expect("fake is TCP").header.header_len);
                    let tcp_options = &fake.bytes[tcp_start + 20..tcp_start + tcp_header_len];
                    assert!(
                        has_tcp_md5_option(tcp_options),
                        "{name}: fake packet must contain TCP MD5 option (kind=19, len=18)"
                    );
                }
            }
        } else {
            assert!(plan.fake_packets.is_empty(), "{name}: no fakes expected");
        }

        for output in &plan.outputs {
            assert_packet_checksums(&output.bytes, &output.address, false);
            if name == "tls_split_wssize" {
                let win_off = usize::from(output.bytes[0] & 0x0f) * 4 + 14;
                assert_eq!(
                    u16::from_be_bytes([output.bytes[win_off], output.bytes[win_off + 1]]),
                    2,
                    "{name}: TCP window size must be clamped to 2"
                );
            }
        }

        let mut segments = release_segments(&plan);
        assert!(segments.len() >= 2, "{name}: expected split outputs");
        if expect_disorder {
            assert!(
                segments.windows(2).any(|pair| pair[0].0 > pair[1].0),
                "{name}: disorder must emit segments out of ascending seq order"
            );
            segments.sort_by_key(|(seq, _, _, _)| *seq);
        }
        let mut expected_seq = origin;
        let mut wire = Vec::new();
        for (seq, payload, _, _) in segments {
            assert_eq!(seq, expected_seq, "{name}: contiguous TCP sequence");
            expected_seq =
                expected_seq.wrapping_add(u32::try_from(payload.len()).expect("payload fits u32"));
            wire.extend_from_slice(&payload);
        }
        assert_eq!(
            wire, hello,
            "{name}: reassembled payload must match original"
        );
    }
}

#[test]
fn oldest_held_tie_breaks_by_flow_key() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
    let low_key = key_with_client_port(100);
    let high_key = key_with_client_port(200);
    let mut pipeline = empty_pipeline();
    seed_hold(&mut pipeline, high_key, &packet, b"x", Duration::ZERO);
    seed_hold(&mut pipeline, low_key, &packet, b"x", Duration::ZERO);

    assert_eq!(pipeline.oldest_held(), Some(low_key));
}

#[test]
fn oldest_held_prefers_time_over_key() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
    let small_key = key_with_client_port(100);
    let large_key = key_with_client_port(200);
    let mut pipeline = empty_pipeline();
    seed_hold(
        &mut pipeline,
        small_key,
        &packet,
        b"x",
        Duration::from_millis(10),
    );
    seed_hold(&mut pipeline, large_key, &packet, b"x", Duration::ZERO);

    assert_eq!(
        pipeline.oldest_held(),
        Some(large_key),
        "first_held_at wins even when its key is larger"
    );
}

#[test]
fn flush_expired_held_releases_holds_in_deadline_order() {
    let mut pipeline = empty_pipeline();
    let first = generate::tcp_packet(TLS_PORT, 1, 0x18, b"first");
    let middle = generate::tcp_packet(TLS_PORT, 1, 0x18, b"middle");
    let later = generate::tcp_packet(TLS_PORT, 1, 0x18, b"later");
    seed_hold(
        &mut pipeline,
        key_with_client_port(30_003),
        &later,
        b"later",
        Duration::from_millis(40),
    );
    seed_hold(
        &mut pipeline,
        key_with_client_port(30_001),
        &first,
        b"first",
        Duration::ZERO,
    );
    seed_hold(
        &mut pipeline,
        key_with_client_port(30_002),
        &middle,
        b"middle",
        Duration::from_millis(20),
    );
    assert!(pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 3);

    // Only the 60 ms deadline is due; the other two stay held.
    pipeline.flush_expired_held(Duration::from_millis(60));
    assert!(pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 2);
    assert_eq!(pipeline.pending_delivery.len(), 1);

    pipeline.flush_expired_held(Duration::from_millis(100));
    assert!(!pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 0);

    let queued: Vec<Vec<u8>> = pipeline
        .pending_delivery
        .iter()
        .map(|item| match item {
            PendingDelivery::Original { packet, .. } => packet.bytes.to_vec(),
            other => panic!("an expired hold must queue an original, got {other:?}"),
        })
        .collect();
    assert_eq!(
        queued,
        vec![
            first.bytes.to_vec(),
            middle.bytes.to_vec(),
            later.bytes.to_vec()
        ]
    );
}

#[test]
fn stale_hold_deadlines_are_ignored() {
    let mut pipeline = empty_pipeline();
    let stale = generate::tcp_packet(TLS_PORT, 1, 0x18, b"stale");
    let live = generate::tcp_packet(TLS_PORT, 1, 0x18, b"live");
    let stale_key = key_with_client_port(40_001);
    let live_key = key_with_client_port(40_002);
    seed_hold(&mut pipeline, stale_key, &stale, b"stale", Duration::ZERO);
    seed_hold(
        &mut pipeline,
        live_key,
        &live,
        b"live",
        Duration::from_millis(20),
    );

    // The released hold leaves a deadline entry behind.
    assert!(pipeline.flush_held_flow(&stale_key));
    assert!(pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 1);
    pipeline.pending_delivery.clear();

    // An extended deadline supersedes the original entry for the live hold.
    pipeline
        .segmented_client_hellos
        .get_mut(&live_key)
        .expect("live hold")
        .held
        .as_mut()
        .expect("held flight")
        .started = Duration::from_millis(100);
    pipeline.note_hold_deadline(live_key, Duration::from_millis(160));

    // Both old entries are due at 80 ms, but neither belongs to a live hold.
    pipeline.flush_expired_held(Duration::from_millis(80));
    assert!(pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 1);
    assert!(pipeline.pending_delivery.is_empty());
    assert!(pipeline.segmented_client_hellos.contains_key(&live_key));

    pipeline.flush_expired_held(Duration::from_millis(160));
    assert!(!pipeline.has_held_flows());
    assert_eq!(pipeline.held_count, 0);
    assert_eq!(pipeline.pending_delivery.len(), 1);
    match pipeline.pending_delivery.front() {
        Some(PendingDelivery::Original { packet, .. }) => {
            assert_eq!(packet.bytes, live.bytes)
        }
        other => panic!("the live hold must be released once, got {other:?}"),
    }
}

#[test]
fn append_respects_the_global_held_bytes_cap() {
    let first_payload = partial_tls_payload(5_000, 2_000);
    let second_payload = partial_tls_payload(5_000, 1_000);
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    // First flight for every flow: 100 * 2000 = 200000 bytes, under the cap.
    for index in 0..100u16 {
        let port = 45_000 + index;
        let base = 1_000 + u32::from(index) * 10_000;
        let syn = with_source_port(generate::tcp_packet(TLS_PORT, base, 0x02, b""), port);
        let first = with_source_port(
            generate::tcp_packet(TLS_PORT, base + 1, 0x18, &first_payload),
            port,
        );
        pipeline.process(syn).expect("SYN");
        assert_eq!(pipeline.process(first).expect("first"), PipelineStep::Held);
    }
    assert!(pipeline.held_bytes <= MAX_HELD_BYTES);

    // Second segments are appends: without eviction on append this reaches
    // 300000 bytes and the cap assertion below fails.
    for index in 0..100u16 {
        let port = 45_000 + index;
        let base = 1_000 + u32::from(index) * 10_000;
        let second = with_source_port(
            generate::tcp_packet(TLS_PORT, base + 1 + 2_000, 0x18, &second_payload),
            port,
        );
        assert_eq!(
            pipeline.process(second).expect("second"),
            PipelineStep::Held
        );
    }

    assert!(
        pipeline.held_bytes <= MAX_HELD_BYTES,
        "append must evict until the global cap holds, got {}",
        pipeline.held_bytes
    );
    assert!(
        !pipeline.pending_delivery.is_empty(),
        "an evicted flow is queued for fail-open delivery"
    );
    assert!(
        pipeline.segmented_client_hellos.len() < 100,
        "at least one flow was evicted"
    );
}

#[test]
fn syn_with_fast_open_payload_is_not_held() {
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    let payload = partial_tls_payload(5_000, 100);
    let syn = generate::tcp_packet(TLS_PORT, 1_000, 0x02, &payload);

    let step = pipeline.process(syn).expect("SYN with payload");

    assert!(
        matches!(step, PipelineStep::Forwarded(_)),
        "a TFO SYN must not be held, got {step:?}"
    );
    assert!(
        pipeline.pending_delivery.is_empty(),
        "a TFO SYN must not enqueue held bytes"
    );
    assert_eq!(pipeline.held_bytes, 0);
    assert!(
        !pipeline.has_held_flows(),
        "a TFO SYN must not keep a held flight"
    );
    assert!(
        pipeline.segmented_client_hellos.is_empty(),
        "a TFO SYN must not create a tracked reassembly entry"
    );
}

#[test]
fn mark_direct_flushes_a_held_flow_before_forgetting_it() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"held");
    let key = key_with_client_port(40_001);
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
    state.start_hold(&packet, b"held", 0x18, Duration::ZERO);
    pipeline.held_bytes = 4;
    pipeline.segmented_client_hellos.insert(key, state);
    pipeline.track_hold(key, Duration::ZERO);

    pipeline.mark_direct(key, Some(2), Duration::ZERO);

    assert_eq!(pipeline.held_bytes, 0);
    assert!(!pipeline.segmented_client_hellos.contains_key(&key));
    match pipeline.pending_delivery.front() {
        Some(PendingDelivery::Original {
            packet: queued,
            flushed: false,
            fail_open: None,
        }) => assert_eq!(queued.bytes, packet.bytes),
        other => panic!("held packet must be queued, got {other:?}"),
    }
}

#[test]
fn fail_open_flush_counts_only_after_fifo_delivery() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"held");
    let key = key_with_client_port(40_002);
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
    state.start_hold(&packet, b"held", 0x18, Duration::ZERO);
    pipeline.held_bytes = 4;
    pipeline.segmented_client_hellos.insert(key, state);
    pipeline.track_hold(key, Duration::ZERO);

    assert!(pipeline.flush_held_flow_fail_open(&key, REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED));
    pipeline.count_fail_open_attempt(REASON_TRANSFORM_UNAVAILABLE_REASSEMBLED);

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 0);
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 0);

    assert_eq!(
        pipeline.run_next().unwrap(),
        PipelineStep::Forwarded(packet)
    );
    assert_eq!(metrics.counter(METRIC_REASSEMBLY_FLUSHED), 1);
    assert_eq!(metrics.counter(ADAPTER_FAIL_OPEN_METRIC), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
}

#[test]
fn a_failing_sink_leaves_the_pending_output_at_the_head() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"queued");
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::failing_always(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    pipeline
        .pending_delivery
        .push_back(PendingDelivery::Original {
            packet: packet.clone(),
            flushed: false,
            fail_open: None,
        });

    let error = pipeline
        .run_next()
        .expect_err("the sink always fails on the pending output");

    assert!(matches!(error, PipelineError::Sink { .. }));
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
    assert_eq!(
        pipeline.pending_delivery.len(),
        1,
        "the failed output must stay queued for the next call"
    );
    match pipeline.pending_delivery.front() {
        Some(PendingDelivery::Original { packet: queued, .. }) => {
            assert_eq!(queued.bytes, packet.bytes)
        }
        other => panic!("the failed output must return to the head, got {other:?}"),
    }
}

#[test]
fn abandon_pending_delivery_drops_the_queue_and_counts_it() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    for byte in [1u8, 2] {
        pipeline
            .pending_delivery
            .push_back(PendingDelivery::Original {
                packet: PacketRecord::new(vec![byte], PacketAddr::outbound()),
                flushed: false,
                fail_open: None,
            });
    }

    assert_eq!(pipeline.abandon_pending_delivery(), 2);

    assert!(pipeline.pending_delivery.is_empty());
    assert_eq!(metrics.counter(METRIC_DELIVERY_DROPPED), 2);
    assert_eq!(
        pipeline.abandon_pending_delivery(),
        0,
        "an empty queue drops nothing"
    );
    assert_eq!(metrics.counter(METRIC_DELIVERY_DROPPED), 2);
}

#[test]
fn global_cap_tie_breaks_by_flow_key() {
    let packet = generate::tcp_packet(TLS_PORT, 1, 0x18, b"x");
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    for port in [200u16, 100u16] {
        let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
        state.start_hold(&packet, b"x", 0x18, Duration::ZERO);
        pipeline
            .segmented_client_hellos
            .insert(key_with_client_port(port), state);
        pipeline.track_hold(key_with_client_port(port), Duration::ZERO);
    }
    pipeline.held_bytes = MAX_HELD_BYTES + 1;

    let current = key_with_client_port(300);
    assert!(pipeline.evict_held_over_cap(&current, Duration::ZERO));

    assert!(
        !pipeline
            .segmented_client_hellos
            .contains_key(&key_with_client_port(100)),
        "the smaller flow key wins the deterministic tie-break"
    );
    assert!(pipeline
        .segmented_client_hellos
        .contains_key(&key_with_client_port(200)));
    assert_eq!(pipeline.pending_delivery.len(), 1);
    assert_eq!(pipeline.held_bytes, MAX_HELD_BYTES);
}

#[test]
fn a_same_id_swap_keeps_the_pinned_profile_and_new_flows_use_the_new_one() {
    use std::collections::BTreeMap;

    use crate::selection::{SelectionPolicy, SelectorController};

    fn config(split_at: usize, id: &StrategyId) -> PipelineConfig {
        PipelineConfig {
            strategies: vec![Strategy::tcp_split(id.clone(), split_at).expect("split profile")]
                .into(),
            ..PipelineConfig::default()
        }
    }

    let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
    let id = StrategyId::new("split");
    let mut candidates = BTreeMap::new();
    candidates.insert(domain.clone(), vec![id.clone()]);

    let first = generate::http_get(generate::ALLOWED_HOST, 1);
    let (first_syn, first_input) = handshake(first);
    let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
        .expect("parse")
        .flow_key();

    // The same 5-tuple is reused after the swap to reach the pinned flow,
    // and a different source port represents a genuinely new flow.
    let pinned_retry = with_source_port(generate::http_get(generate::ALLOWED_HOST, 2), 51_515);
    let (pinned_syn, pinned_input) = handshake(pinned_retry);
    let new_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 10), 51_516);
    let (new_syn, new_input) = handshake(new_flow);

    let mut pipeline = Pipeline::new(
        config(1, &id),
        FakePacketSource::new([
            first_syn,
            first_input,
            pinned_syn,
            pinned_input,
            new_syn,
            new_input,
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates,
    ));

    assert!(matches!(
        pipeline.run_next().expect("first SYN"),
        PipelineStep::Forwarded(_)
    ));
    let step = pipeline.run_next().expect("first ClientHello");
    assert!(
        matches!(step, PipelineStep::Injected(_)),
        "unexpected step: {step:?}"
    );
    let sent = pipeline.sink().sent();
    assert_eq!(
        tcp_payload_len(&sent[sent.len() - 2]),
        1,
        "the old profile split at offset 1"
    );

    // Reach the pinned decision again without releasing the selector pin.
    // A same-id reconfiguration must not rewrite the captured strategy.
    pipeline.pending_handshakes.clear();
    pipeline.flows.remove(&first_flow);
    pipeline.replace_config(config(10, &id));

    assert!(matches!(
        pipeline.run_next().expect("pinned SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("pinned ClientHello"),
        PipelineStep::Injected(_)
    ));
    let sent = pipeline.sink().sent();
    assert_eq!(
        tcp_payload_len(&sent[sent.len() - 2]),
        1,
        "the pinned flow must keep the old split offset"
    );
    assert!(
        pipeline.pinned_strategies.contains_key(&first_flow),
        "the exact old strategy is retained while the pin is active"
    );

    assert!(matches!(
        pipeline.run_next().expect("new SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("new ClientHello"),
        PipelineStep::Injected(_)
    ));
    let sent = pipeline.sink().sent();
    assert_eq!(
        tcp_payload_len(&sent[sent.len() - 2]),
        10,
        "a new flow must use the new split offset"
    );

    pipeline.complete_handshake(&first_flow);
    assert!(
        !pipeline.pinned_strategies.contains_key(&first_flow),
        "handshake completion releases the pinned strategy snapshot"
    );
}

#[test]
fn a_pinned_flow_keeps_its_old_strategy_arc_across_a_same_id_swap() {
    use std::collections::BTreeMap;

    use crate::selection::{SelectionPolicy, SelectorController};

    fn config(split_at: usize, id: &StrategyId) -> PipelineConfig {
        PipelineConfig {
            strategies: vec![Strategy::tcp_split(id.clone(), split_at).expect("split profile")]
                .into(),
            ..PipelineConfig::default()
        }
    }

    let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
    let id = StrategyId::new("split");
    let mut candidates = BTreeMap::new();
    candidates.insert(domain, vec![id.clone()]);

    let first = generate::http_get(generate::ALLOWED_HOST, 1);
    let (first_syn, first_input) = handshake(first);
    let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
        .expect("parse")
        .flow_key();

    let mut pipeline = Pipeline::new(
        config(1, &id),
        FakePacketSource::new([first_syn, first_input]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates,
    ));

    assert!(matches!(
        pipeline.run_next().expect("SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("ClientHello"),
        PipelineStep::Injected(_)
    ));

    let old = Arc::clone(
        pipeline
            .config
            .strategy(&id)
            .expect("the startup strategy is registered"),
    );
    let pinned = pipeline
        .pinned_strategies
        .get(&first_flow)
        .expect("the applied flow captured a pin");
    assert!(
        Arc::ptr_eq(pinned, &old),
        "the pin shares the registry profile instead of copying it"
    );

    pipeline.pending_handshakes.clear();
    pipeline.flows.remove(&first_flow);
    pipeline.replace_config(config(10, &id));

    let new = pipeline
        .config
        .strategy(&id)
        .expect("the swap installs the same id");
    assert!(
        !Arc::ptr_eq(&old, new),
        "the same-id swap installs a new profile object"
    );
    let pinned = pipeline
        .pinned_strategies
        .get(&first_flow)
        .expect("the pin survives the config swap");
    assert!(
        Arc::ptr_eq(pinned, &old),
        "the pinned flow still sees the old profile object"
    );
    assert_eq!(pinned.profile, old.profile);

    pipeline.complete_handshake(&first_flow);
    assert!(!pipeline.pinned_strategies.contains_key(&first_flow));
}

#[test]
fn a_removed_strategy_is_retained_only_while_a_pin_references_it() {
    use std::collections::BTreeMap;

    use crate::selection::{SelectionPolicy, SelectorController};

    let domain = DomainName::parse(generate::ALLOWED_HOST).expect("valid domain");
    let split = StrategyId::new("split");
    let other = StrategyId::new("other");
    let mut candidates = BTreeMap::new();
    candidates.insert(domain.clone(), vec![split.clone()]);

    let first = generate::http_get(generate::ALLOWED_HOST, 1);
    let (first_syn, first_input) = handshake(first);
    let first_flow = PacketView::parse(&first_input.bytes, &first_input.addr)
        .expect("parse")
        .flow_key();
    let pinned_retry = generate::http_get(generate::ALLOWED_HOST, 2);
    let (pinned_syn, pinned_input) = handshake(pinned_retry);
    let new_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 10), 51_516);
    let (new_syn, new_input) = handshake(new_flow);
    let late_flow = with_source_port(generate::http_get(generate::ALLOWED_HOST, 20), 51_517);
    let (late_syn, late_input) = handshake(late_flow);

    let initial = PipelineConfig {
        strategies: vec![Strategy::tcp_split(split.clone(), 1).expect("split profile")].into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        initial,
        FakePacketSource::new([
            first_syn,
            first_input,
            pinned_syn,
            pinned_input,
            new_syn,
            new_input,
            late_syn,
            late_input,
        ]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(SelectorController::new(
        SelectionPolicy::default(),
        candidates,
    ));

    assert!(matches!(
        pipeline.run_next().expect("first SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(matches!(
        pipeline.run_next().expect("first ClientHello"),
        PipelineStep::Injected(_)
    ));

    pipeline.pending_handshakes.clear();
    pipeline.flows.remove(&first_flow);
    let replacement = PipelineConfig {
        strategies: vec![Strategy::tcp_split(other, 5).expect("other split profile")].into(),
        ..PipelineConfig::default()
    };
    pipeline.replace_config(replacement.clone());
    assert!(
        pipeline.config.strategy(&split).is_some(),
        "the removed strategy is retained while a pin references it"
    );
    pipeline.controller_mut().replace_policy(
        SelectionPolicy::default(),
        BTreeMap::new(),
        Duration::ZERO,
    );

    assert!(matches!(
        pipeline.run_next().expect("pinned SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(
            pipeline.run_next().expect("former pinned ClientHello"),
            PipelineStep::Forwarded(_)
        ),
        "removing every candidate evicts the domain and releases its pin"
    );

    assert!(matches!(
        pipeline.run_next().expect("new SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(
            pipeline.run_next().expect("new ClientHello"),
            PipelineStep::Forwarded(_)
        ),
        "a new flow with no candidates goes direct"
    );

    pipeline.complete_handshake(&first_flow);
    assert!(
        !pipeline.retained_strategies.contains(&split),
        "the retained-id bookkeeping is released with the last pin"
    );
    assert!(
        pipeline.config.strategy(&split).is_none(),
        "the registry entry is removed when the last pin completes"
    );

    // A selector that still returns the removed id now fails open direct:
    // the registry no longer contains a profile for it.
    let mut late_candidates = BTreeMap::new();
    late_candidates.insert(domain, vec![split]);
    pipeline.controller_mut().replace_policy(
        SelectionPolicy::default(),
        late_candidates,
        Duration::ZERO,
    );
    assert!(matches!(
        pipeline.run_next().expect("late SYN"),
        PipelineStep::Forwarded(_)
    ));
    assert!(
        matches!(
            pipeline.run_next().expect("late ClientHello"),
            PipelineStep::Forwarded(_)
        ),
        "a new flow cannot use a removed strategy that has no pin"
    );

    pipeline.replace_config(replacement);
    assert!(
        pipeline
            .config
            .strategy(&StrategyId::new("split"))
            .is_none(),
        "without a pin the removed strategy is no longer retained after a swap"
    );
}

#[test]
fn replace_config_preserves_startup_flow_capacity_and_ttl() {
    let initial = PipelineConfig {
        flow_capacity: 8,
        flow_ttl: Duration::from_secs(30),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        initial,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );

    pipeline.replace_config(PipelineConfig {
        flow_capacity: 999,
        flow_ttl: Duration::from_secs(999),
        handshake_budget: Duration::from_millis(11),
        ..PipelineConfig::default()
    });

    assert_eq!(pipeline.config.flow_capacity, 8);
    assert_eq!(pipeline.config.flow_ttl, Duration::from_secs(30));
    assert_eq!(
        pipeline.config.handshake_budget,
        Duration::from_millis(11),
        "other runtime settings still update"
    );
}

#[test]
fn zero_flow_capacity_does_not_grow_the_direct_map() {
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            flow_capacity: 0,
            ..PipelineConfig::default()
        },
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    );
    for port in 1000..1100 {
        pipeline.mark_direct(key_with_client_port(port), None, Duration::from_secs(1));
    }
    assert!(
        pipeline.direct_flows.is_empty(),
        "zero capacity means no flow tracking: {} entries",
        pipeline.direct_flows.len()
    );
}

#[test]
fn a_panicking_passive_gate_keeps_the_flow_ttl() {
    #[derive(Default)]
    struct PanicGate {
        inner: RecordingController,
    }

    impl Controller for PanicGate {
        fn decide(&self, flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
            self.inner.decide(flow, domain)
        }

        fn observe(&self, event: &AuditEvent) {
            self.inner.observe(event);
        }

        fn passive_timeout_active(&self) -> bool {
            panic!("the passive gate must not unwind the packet thread")
        }
    }

    let config = PipelineConfig {
        flow_ttl: Duration::from_secs(120),
        handshake_outcome_timeout: Some(Duration::from_secs(10)),
        ..PipelineConfig::default()
    };
    let pipeline = Pipeline::new(
        config,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicGate::default());

    assert_eq!(
        pipeline.observed_handshake_ttl(),
        Duration::from_secs(120),
        "a failed gate keeps the long deadline instead of failing traffic"
    );
}

#[test]
fn transform_panic_handler_counts_and_audits() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(RecordingController::default());
    let flow = FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        51_515,
        443,
        Protocol::Tcp,
    );
    let domain = DomainName::parse("example.com").expect("valid domain");
    let strategy = StrategyId::new("split");
    let packet = PacketRecord::new(vec![0xde, 0xad, 0xbe, 0xef], PacketAddr::outbound());
    let expected = packet.clone();

    let result = pipeline.fail_open_direct(
        &flow,
        &domain,
        Some(&strategy),
        REASON_TRANSFORM_PANIC,
        packet,
    );

    assert_eq!(
        result.expect("fail-open forwards"),
        PipelineStep::Forwarded(expected)
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_TRANSFORM_PANIC), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
    assert_eq!(metrics.counter(METRIC_DIRECT), 1);
    assert_eq!(pipeline.controller().completes, 1);
    let events = pipeline.controller().events.borrow();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some(REASON_TRANSFORM_PANIC));
    assert_eq!(events[0].strategy.as_ref(), Some(&strategy));
}

/// Clock, который паникует при первом обращении.
struct PanicClock;

impl Clock for PanicClock {
    fn now(&self) -> Duration {
        panic!("clock must not be read before the outcome metrics")
    }

    fn wall_clock_ms(&self) -> u64 {
        panic!("wall clock must not be read before the outcome metrics")
    }
}

/// Controller, который паникует на исходах handshake.
struct PanicController;

impl Controller for PanicController {
    fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
        Decision::Direct
    }

    fn observe(&self, _event: &AuditEvent) {}

    fn record_success(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
        panic!("controller success handler must not unwind the pipeline")
    }

    fn record_failure(
        &mut self,
        _flow: &FlowKey,
        _domain: &DomainName,
        _strategy: &StrategyId,
        _latency: Duration,
        _now: Duration,
    ) {
        panic!("controller failure handler must not unwind the pipeline")
    }
}

fn handshake_flow() -> FlowKey {
    FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        51_515,
        443,
        Protocol::Tcp,
    )
}

#[test]
fn handshake_outcomes_are_counted_once_before_a_panicking_clock() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        PanicClock,
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = handshake_flow();
    let domain = DomainName::parse("example.com").expect("valid domain");
    let strategy = StrategyId::new("split");

    pipeline.record_success(&flow, &domain, &strategy, Duration::from_micros(1_200));
    pipeline.record_failure(&flow, &domain, &strategy, Duration::from_micros(3_400));

    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(
        metrics.observations(),
        vec![
            (
                HANDSHAKE_LATENCY_METRIC.to_owned(),
                Duration::from_micros(1_200)
            ),
            (
                HANDSHAKE_LATENCY_METRIC.to_owned(),
                Duration::from_micros(3_400)
            ),
        ],
        "each outcome observes its latency exactly once, before the clock"
    );
    assert_eq!(
        metrics.counter(METRIC_CLOCK_ERRORS),
        2,
        "a panicking clock is still counted separately for each outcome"
    );
}

#[test]
fn handshake_outcomes_are_counted_once_before_a_panicking_controller() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(PanicController);
    let flow = handshake_flow();
    let domain = DomainName::parse("example.com").expect("valid domain");
    let strategy = StrategyId::new("split");

    pipeline.record_success(&flow, &domain, &strategy, Duration::from_micros(800));
    pipeline.record_failure(&flow, &domain, &strategy, Duration::from_micros(2_100));

    assert_eq!(metrics.counter(HANDSHAKE_SUCCESS_METRIC), 1);
    assert_eq!(metrics.counter(HANDSHAKE_FAILURE_METRIC), 1);
    assert_eq!(metrics.observations().len(), 2);
    assert_eq!(
        metrics.counter(METRIC_CLOCK_ERRORS),
        0,
        "the clock is healthy; only the controller panics"
    );
}

#[test]
fn delivered_fail_open_counts_the_typed_adapter_metric() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = handshake_flow();
    let domain = DomainName::parse("example.com").expect("valid domain");
    let strategy = StrategyId::new("split");
    let packet = PacketRecord::new(vec![0xde, 0xad], PacketAddr::outbound());

    let result =
        pipeline.fail_open_direct(&flow, &domain, Some(&strategy), REASON_POLICY_PANIC, packet);

    assert!(matches!(result, Ok(PipelineStep::Forwarded(_))));
    assert_eq!(
        metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
        1,
        "the original was delivered, so adapter.fail_open counts it"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 0);
}

#[test]
fn failed_fail_open_keeps_the_attempt_counters_without_the_delivered_metric() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::failing_after(0),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = handshake_flow();
    let domain = DomainName::parse("example.com").expect("valid domain");
    let strategy = StrategyId::new("split");
    let packet = PacketRecord::new(vec![0xde, 0xad], PacketAddr::outbound());

    let result =
        pipeline.fail_open_direct(&flow, &domain, Some(&strategy), REASON_POLICY_PANIC, packet);

    assert!(result.is_err(), "the fallback original was not delivered");
    assert_eq!(
        metrics.counter(ADAPTER_FAIL_OPEN_METRIC),
        0,
        "adapter.fail_open counts delivered fail-open only"
    );
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_POLICY_PANIC), 1);
    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_FAILED), 1);
    assert_eq!(metrics.counter(METRIC_SINK_ERRORS), 1);
}

#[test]
fn tls_alert_detection_requires_a_complete_alert_record() {
    assert!(is_tls_alert(&[21, 3, 3, 0, 2, 2, 40]));
    assert!(is_tls_alert(&[21, 3, 4, 0, 2, 2, 40]));
    assert!(!is_tls_alert(&[21, 3]));
    assert!(!is_tls_alert(&[21, 3, 3, 0, 2, 2]));
    assert!(!is_tls_alert(&[22, 3, 3, 0, 2, 2, 40]));
    assert!(!is_tls_alert(&[21, 3, 3, 0, 4, 2, 40, 0]));
    assert!(!is_tls_alert(&[21, 3, 9, 0, 2, 2, 40]));
}

#[test]
fn outbound_fin_while_pending_records_a_client_abort() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = key_with_client_port(41_000);
    pipeline.pending_handshakes.insert(
        flow,
        PendingHandshake::new(
            Duration::ZERO,
            crate::RuleKey::domain(adpi_model::DomainName::parse("x.com").expect("valid domain")),
            StrategyId::new("tls_split"),
            true,
            None,
            crate::traits::FlowProbeOwnership::default(),
            pipeline.network_generation,
        ),
    );
    let fin = with_source_port(
        generate::tcp_packet(TLS_PORT, 5, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
        41_000,
    );
    pipeline.process(fin).expect("FIN forwards");
    assert_eq!(metrics.counter("detect.client_abort"), 1);
}
#[test]
fn an_http_fin_is_not_a_client_abort() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = key_with_client_port(41_100);
    pipeline.pending_handshakes.insert(
        flow,
        PendingHandshake::new(
            Duration::ZERO,
            crate::RuleKey::domain(
                adpi_model::DomainName::parse("example.com").expect("valid domain"),
            ),
            StrategyId::new("tls_split"),
            false,
            None,
            crate::traits::FlowProbeOwnership::default(),
            pipeline.network_generation,
        ),
    );
    let fin = with_source_port(
        generate::tcp_packet(TLS_PORT, 5, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
        41_100,
    );
    pipeline.process(fin).expect("FIN forwards");
    assert_eq!(
        metrics.counter("detect.client_abort"),
        0,
        "an HTTP pin is not a TLS handshake"
    );
}

#[test]
fn an_http_request_is_not_recorded_as_a_client_hello() {
    struct ApplySplit;
    impl Controller for ApplySplit {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Apply(StrategyId::new("http_host_split"))
        }

        fn observe(&self, _event: &AuditEvent) {}
    }
    let metrics = FakeMetrics::new();
    let config = PipelineConfig {
        strategies: vec![
            Strategy::tcp_split(StrategyId::new("http_host_split"), 10).expect("profile")
        ]
        .into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplySplit);
    let client = 43_000_u16;
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let syn = with_source_port(generate::tcp_packet(HTTP_PORT, 10, 0x02, b""), client);
    let request_packet =
        with_source_port(generate::tcp_packet(HTTP_PORT, 11, 0x18, request), client);
    pipeline.process(syn).expect("SYN");
    pipeline.process(request_packet).expect("HTTP request");

    assert_eq!(
        metrics.counter("detect.hello"),
        0,
        "only a TLS ClientHello is a classification"
    );
}

#[test]
fn client_abort_reaches_the_endpoint_after_classification() {
    struct ApplySplit;
    impl Controller for ApplySplit {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Apply(StrategyId::new("split"))
        }

        fn observe(&self, _event: &AuditEvent) {}
    }
    let metrics = FakeMetrics::new();
    let config = PipelineConfig {
        strategies:
            vec![Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile")].into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplySplit);
    let client = 43_100_u16;
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
    let hello_packet = with_source_port(generate::tcp_packet(TLS_PORT, 11, 0x18, &hello), client);
    pipeline.process(syn).expect("SYN");
    pipeline.process(hello_packet).expect("ClientHello");
    let fin = with_source_port(
        generate::tcp_packet(TLS_PORT, 12, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
        client,
    );
    pipeline.process(fin).expect("FIN");

    assert_eq!(metrics.counter("detect.client_abort"), 1);
    let rule = RuleKey::domain(DomainName::parse(generate::ALLOWED_HOST).expect("domain"));
    let endpoint = pipeline
        .health()
        .endpoint(&rule, Ipv4Addr::new(198, 51, 100, 20))
        .expect("endpoint");
    assert_eq!(endpoint.client_abort, 1);
}
#[test]
fn flushed_held_payload_makes_a_later_reset_established() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let client = 45_000_u16;
    let flow = key_with_client_port(client);
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
    pipeline.process(syn.clone()).expect("SYN");
    let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
    state.start_hold(&syn, &hello[..32], 0x18, Duration::ZERO);
    pipeline.segmented_client_hellos.insert(flow, state);
    pipeline.track_hold(flow, Duration::ZERO);
    // FIN выталкивает удержанный payload в FIFO, не начиная новое
    // соединение: RST после такого флаша — уже не connect refusal.
    let fin = with_source_port(
        generate::tcp_packet(TLS_PORT, 20, TCP_FLAG_FIN | TCP_FLAG_ACK, b""),
        client,
    );
    pipeline.process(fin).expect("FIN interrupts the hold");
    assert!(pipeline
        .flows
        .lookup(&flow, Duration::ZERO)
        .is_some_and(|entry| entry.has_payload()));

    let reset = inbound_packet(client, generate::HTTPS_PORT, 21, 0x04);
    pipeline.process(reset).expect("RST");
    assert_eq!(metrics.counter("detect.connect_reset"), 0);
    assert_eq!(metrics.counter("detect.rst_unclassified"), 1);
}
#[test]
fn a_syn_on_a_held_flow_still_resets_the_ledger_binding() {
    struct ApplySplit;
    impl Controller for ApplySplit {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Apply(StrategyId::new("split"))
        }

        fn observe(&self, _event: &AuditEvent) {}
    }
    let metrics = FakeMetrics::new();
    let config = PipelineConfig {
        strategies:
            vec![Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile")].into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplySplit);
    let client = 41_101_u16;
    let flow = key_with_client_port(client);
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
    let hello_packet = with_source_port(generate::tcp_packet(TLS_PORT, 11, 0x18, &hello), client);
    pipeline.process(syn).expect("SYN");
    pipeline.process(hello_packet).expect("ClientHello");
    assert!(
        pipeline.health().has_hello(flow, Duration::ZERO),
        "the classified flow must be bound"
    );

    // A held ClientHello on the same flow makes the next SYN take the
    // interrupt_hold path before ordinary classification.
    let held = with_source_port(
        generate::tcp_packet(TLS_PORT, 20, 0x18, &hello[..32]),
        client,
    );
    let mut state = SegmentedClientHello::new(2, Duration::ZERO, Duration::ZERO);
    state.start_hold(&held, &hello[..32], 0x18, Duration::ZERO);
    pipeline.segmented_client_hellos.insert(flow, state);
    pipeline.track_hold(flow, Duration::ZERO);
    assert!(pipeline.flow_is_holding(&flow), "the hold must be active");
    let next_syn = with_source_port(generate::tcp_packet(TLS_PORT, 30, 0x02, b""), client);
    pipeline.process(next_syn).expect("SYN while holding");

    assert!(
        !pipeline.flow_is_holding(&flow),
        "the SYN must interrupt the seeded hold"
    );
    assert!(
        !pipeline.health().has_hello(flow, Duration::ZERO),
        "a new SYN must clear the previous connection binding"
    );
}
#[test]
fn late_outcome_from_previous_network_cannot_rank_the_same_rule() {
    let domain = adpi_model::DomainName::parse("example.com").unwrap();
    let strategy = StrategyId::new("tls_split");
    let mut controller = crate::selection::SelectorController::new(
        crate::selection::SelectionPolicy::default(),
        std::collections::BTreeMap::from([(domain.clone(), vec![strategy.clone()])]),
    );
    controller.set_auto_switch(true);
    let mut pipeline = empty_pipeline().with_controller(controller);
    let flow = key_with_client_port(41_001);
    let pending = |generation| {
        PendingHandshake::new(
            Duration::ZERO,
            crate::RuleKey::domain(domain.clone()),
            strategy.clone(),
            true,
            None,
            crate::traits::FlowProbeOwnership::default(),
            generation,
        )
    };
    let late = pending(pipeline.network_generation);
    pipeline
        .pending_handshakes
        .insert(flow, pending(pipeline.network_generation));
    pipeline.network_changed();
    assert!(pipeline.pending_handshakes.is_empty());
    let now = Duration::from_secs(1);
    assert_eq!(
        pipeline
            .controller_mut()
            .decide_at(&flow, Some(&domain), now),
        Decision::Apply(strategy.clone())
    );
    pipeline.finish_pending_handshake(flow, late, HandshakeOutcome::Timeout, now);
    assert_eq!(
        pipeline.controller().pinned_strategy(&flow),
        Some(strategy.clone())
    );
    pipeline.finish_pending_handshake(
        flow,
        pending(pipeline.network_generation),
        HandshakeOutcome::Success,
        now,
    );
    let state = pipeline.controller().domain_state(&domain).unwrap();
    let score = state.score(&strategy).unwrap();
    assert_eq!((score.attempts(), score.successes()), (1, 1));
}

#[test]
fn an_expired_pending_handshake_records_a_timeout() {
    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    );
    let flow = key_with_client_port(41_001);
    pipeline.pending_handshakes.insert(
        flow,
        PendingHandshake::new(
            Duration::ZERO,
            crate::RuleKey::domain(adpi_model::DomainName::parse("x.com").expect("valid domain")),
            StrategyId::new("tls_split"),
            true,
            None,
            crate::traits::FlowProbeOwnership::default(),
            pipeline.network_generation,
        ),
    );
    pipeline.prune_at(Duration::from_secs(1_000_000), true);
    assert_eq!(metrics.counter("detect.timeout"), 1);
}

#[test]
fn sticky_direct_flush_held_flow_keeps_current_packet() {
    let mut pipeline = empty_pipeline();
    let client = 41_200_u16;
    let flow = key_with_client_port(client);
    let held = with_source_port(
        generate::tcp_packet(TLS_PORT, 20, 0x18, b"held-segment"),
        client,
    );
    let current = with_source_port(
        generate::tcp_packet(TLS_PORT, 32, 0x18, b"current-segment"),
        client,
    );

    seed_hold(&mut pipeline, flow, &held, b"held-segment", Duration::ZERO);
    pipeline.direct_flows.insert(
        flow,
        DirectFlow {
            until: Duration::from_secs(60),
            origin: Some(20),
        },
    );

    let step = pipeline
        .process(current.clone())
        .expect("sticky direct flush");
    assert_eq!(step, PipelineStep::Held);
    assert!(!pipeline.flow_is_holding(&flow));
    assert_eq!(pipeline.pending_delivery.len(), 2);

    let queued: Vec<Vec<u8>> = pipeline
        .pending_delivery
        .iter()
        .map(|item| match item {
            PendingDelivery::Original { packet, .. } => packet.bytes.to_vec(),
            other => panic!("expected Original in FIFO, got {other:?}"),
        })
        .collect();
    assert_eq!(queued, vec![held.bytes.to_vec(), current.bytes.to_vec()]);
}

#[test]
fn inbound_fast_direct_triggers_only_after_verdict_is_closed() {
    struct ApplySplit;
    impl Controller for ApplySplit {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Apply(StrategyId::new("split"))
        }

        fn observe(&self, _event: &AuditEvent) {}
    }

    let metrics = FakeMetrics::new();
    let config = PipelineConfig {
        max_data_packets: 1,
        strategies:
            vec![Strategy::tls_record_split(StrategyId::new("split"), 20).expect("profile")].into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(Vec::<PacketRecord>::new()),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplySplit);

    let client = 41_201_u16;
    let flow = key_with_client_port(client);
    let hello = generate::tls_client_hello_payload(generate::ALLOWED_HOST);
    let syn = with_source_port(generate::tcp_packet(TLS_PORT, 10, 0x02, b""), client);
    let synack = inbound_packet(client, TLS_PORT, 1, 0x12);
    let hello_pkt = with_source_port(generate::tcp_packet(TLS_PORT, 11, 0x18, &hello), client);
    let mut server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
    let server_hello_pkt = {
        let packet = generate::tcp_packet(TLS_PORT, 2, 0x18, &server_hello);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&TLS_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client.to_be_bytes());
        let src = bytes[12..16].to_vec();
        let dst = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&dst);
        bytes[16..20].copy_from_slice(&src);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    };
    server_hello.clear();

    let make_inbound_app = |seq: u32, payload_len: usize| {
        let mut rec = vec![0x17, 0x03, 0x03];
        rec.extend_from_slice(&(payload_len as u16).to_be_bytes());
        rec.resize(5 + payload_len, 0xaa);
        let packet = generate::tcp_packet(TLS_PORT, seq, 0x18, &rec);
        let mut bytes = packet.bytes().to_vec();
        bytes[20..22].copy_from_slice(&TLS_PORT.to_be_bytes());
        bytes[22..24].copy_from_slice(&client.to_be_bytes());
        let src = bytes[12..16].to_vec();
        let dst = bytes[16..20].to_vec();
        bytes[12..16].copy_from_slice(&dst);
        bytes[16..20].copy_from_slice(&src);
        fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
        fix_tcp_checksum(&mut bytes).expect("TCP checksum");
        PacketRecord::new(bytes, PacketAddr::inbound())
    };

    pipeline.process(syn).expect("SYN");
    pipeline.process(synack).expect("SYN-ACK");
    pipeline.process(hello_pkt).expect("ClientHello");
    pipeline.process(server_hello_pkt).expect("ServerHello");

    // Client app data #1 (past max_data_packets=1) takes outbound fast_direct,
    // skipping traffic/verdicts accounting.
    let client_app = with_source_port(
        generate::tcp_packet(
            TLS_PORT,
            11 + hello.len() as u32,
            0x18,
            &[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4],
        ),
        client,
    );
    pipeline.process(client_app).expect("outbound fast direct");
    assert_eq!(metrics.counter(METRIC_FAST_DIRECT), 1);
    assert!(!pipeline.verdicts.is_verdict_closed(&flow));

    // Inbound app data #1: verdict is still open, so inbound must NOT fast-direct;
    // it reaches HEALTHY_BYTES (32 KiB) and closes the verdict as Healthy.
    let big_inbound = make_inbound_app(100, crate::verdicts::HEALTHY_BYTES as usize);
    pipeline
        .process(big_inbound)
        .expect("inbound closes verdict");
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        1,
        "inbound must still inspect while verdict is open"
    );
    assert!(pipeline.verdicts.is_verdict_closed(&flow));

    // Inbound app data #2: verdict is now closed and cutoff is exceeded -> inbound fast-direct!
    let next_inbound = make_inbound_app(40_000, 500);
    pipeline.process(next_inbound).expect("inbound fast direct");
    assert_eq!(
        metrics.counter(METRIC_FAST_DIRECT),
        2,
        "inbound takes fast-direct once cutoff is reached and verdict is closed"
    );
}

#[test]
fn syndata_applies_only_to_pure_syn_via_peek_strategy_and_fails_open_when_disabled() {
    use adpi_model::DomainName;
    use adpi_strategies::SynDataProfile;

    struct PeekController {
        strategy: Option<StrategyId>,
    }
    impl Controller for PeekController {
        fn decide(&self, _flow: &FlowKey, _domain: Option<&DomainName>) -> Decision {
            Decision::Direct
        }
        fn observe(&self, _event: &AuditEvent) {}
        fn peek_strategy(
            &self,
            _domain: Option<&DomainName>,
            _ip: std::net::Ipv4Addr,
            _now: Duration,
        ) -> Option<StrategyId> {
            self.strategy.clone()
        }
    }

    let host = DomainName::parse("www.google.com").expect("host");
    let syn_id = StrategyId::new("tls_syndata");
    let syn_strategy = Strategy::new(
        syn_id.clone(),
        StrategyProfile::SynData(SynDataProfile::tls_client_hello(host)),
    );
    let syn_packet = generate::tcp_packet(TLS_PORT, 100, TCP_FLAG_SYN, b"");

    let config = PipelineConfig {
        strategies: vec![syn_strategy].into(),
        ..PipelineConfig::default()
    };
    let mut pipeline = Pipeline::new(
        config,
        FakePacketSource::new(vec![syn_packet.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PeekController {
        strategy: Some(syn_id),
    });

    let step = pipeline.run_next().expect("syndata step");
    let PipelineStep::Injected(plan) = step else {
        panic!("expected Injected(plan) for pure SYN syndata, got {step:?}");
    };
    assert!(!plan.is_fail_open());
    assert_eq!(pipeline.sink().sent().len(), 1);
    let sent = &pipeline.sink().sent()[0];
    let out_view = PacketView::parse(sent.bytes(), &sent.addr).expect("parse rebuilt syn");
    let ip_len = usize::from(out_view.ipv4().header_len);
    assert_eq!(
        u16::from_be_bytes([sent.bytes()[10], sent.bytes()[11]]),
        adpi_packet::ipv4_header_checksum(sent.bytes()).expect("ipv4 csum")
    );
    assert_eq!(
        u16::from_be_bytes([sent.bytes()[ip_len + 16], sent.bytes()[ip_len + 17]]),
        adpi_packet::tcp_checksum(sent.bytes()).expect("tcp csum")
    );
    assert!(!out_view.tcp().expect("tcp").payload.is_empty());

    // Flow must NOT be marked classified by syndata.
    let flow = PacketView::parse(&syn_packet.bytes, &syn_packet.addr)
        .expect("parse")
        .flow_key();
    assert!(pipeline
        .flows
        .lookup(&flow, Duration::from_secs(0))
        .is_some_and(|e| !e.is_classified()));

    // Without syndata in config, pure SYN is forwarded unchanged.
    let mut pipeline2 = Pipeline::new(
        PipelineConfig::default(),
        FakePacketSource::new(vec![syn_packet.clone()]),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(PeekController {
        strategy: Some(StrategyId::new("tls_syndata")),
    });
    let step2 = pipeline2.run_next().expect("forwarded syn");
    assert!(matches!(step2, PipelineStep::Forwarded(_)));
}

#[test]
fn voice_fake_pre_junk_pipeline_emits_burst_with_and_without_delay() {
    use adpi_strategies::{VoiceFakeMode, VoiceFakeProfile};

    let mut discovery = vec![0u8; 74];
    discovery[1] = 0x01;
    discovery[3] = 0x46;
    let udp_len = 8 + discovery.len();
    let total_len = 20 + udp_len;
    let mut raw = vec![0u8; total_len];
    raw[0] = 0x45;
    raw[2..4].copy_from_slice(&u16::try_from(total_len).expect("len").to_be_bytes());
    raw[8] = 64;
    raw[9] = adpi_packet::IPPROTO_UDP;
    raw[12..16].copy_from_slice(&[10, 0, 0, 2]);
    raw[16..20].copy_from_slice(&[198, 51, 100, 10]);
    raw[20..22].copy_from_slice(&51_000u16.to_be_bytes());
    raw[22..24].copy_from_slice(&50_005u16.to_be_bytes());
    raw[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp len").to_be_bytes());
    raw[28..].copy_from_slice(&discovery);
    let csum = adpi_packet::ipv4_header_checksum(&raw).expect("ipv4 csum");
    raw[10..12].copy_from_slice(&csum.to_be_bytes());
    let pkt = PacketRecord::new(raw, PacketAddr::outbound());

    for delay_ms in [0u16, 5u16] {
        let profile = VoiceFakeProfile::with_mode(0, 2, VoiceFakeMode::PreJunk, delay_ms)
            .expect("pre_junk profile");
        let config = PipelineConfig {
            quic: Some(crate::QuicPipelineConfig {
                action: crate::QuicAction::Fake,
                fake: None,
                allowlist: crate::rules::RuleCandidates::default(),
                fragment_bytes: 0,
                voice: Some(profile),
                udplen_increment: None,
            }),
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(
            config,
            FakePacketSource::new(vec![pkt.clone()]),
            FakePacketSink::new(),
            FakeClock::new(),
            FakeMetrics::new(),
            InMemoryResolver::new(),
        );
        let started = std::time::Instant::now();
        let step = pipeline.run_next().expect("voice pre_junk step");
        let elapsed = started.elapsed();
        assert!(matches!(step, PipelineStep::Forwarded(_)));
        // 1 VOICE_PRE + 2 * 2 junk + 1 real discovery = 6 packets
        assert_eq!(pipeline.sink().sent().len(), 6, "delay_ms={delay_ms}");
        if delay_ms > 0 {
            assert!(
                elapsed >= Duration::from_millis(3),
                "expected brief post-burst sleep, got {elapsed:?}"
            );
        }
    }
}

#[test]
fn mlkem_grease_ech_segmented_client_hello_phase2_opt_in_profiles() {
    use adpi_strategies::{
        CompositeProfile, FakeClientHelloTemplate, FakeTlsOptions, FakeTlsProfile,
        HostFakeSplitOptions, HostFakeSplitProfile, SeqOvlPattern, SynDataProfile,
        TlsRecordSplitProfile, TlsSplitPosition,
    };

    let hello = mlkem_grease_ech_client_hello(generate::ALLOWED_HOST);
    assert!(hello.len() > 1460);
    let fake_host = adpi_model::DomainName::parse("www.google.com").expect("fake host");
    let addr = PacketAddr::outbound();

    let hfs = Strategy::new(
        StrategyId::new("tls_hostfakesplit"),
        StrategyProfile::HostFakeSplit(
            HostFakeSplitProfile::new(HostFakeSplitOptions {
                fake_host: fake_host.clone(),
                ttl: 8,
                auto_ttl: None,
                midhost: Some(TlsSplitPosition::MID_SLD),
                disorder_after: true,
                altorder: 0,
                nofake2: false,
                badsum: false,
                tcp_md5: true,
                ip_id_zero: false,
                ack_offset: 0,
            })
            .expect("hfs"),
        ),
    );
    let fake_ts = Strategy::new(
        StrategyId::new("tls_fake_ts_md5"),
        StrategyProfile::Composite(
            CompositeProfile::new(
                Some(
                    FakeTlsProfile::with_options(FakeTlsOptions {
                        sni: fake_host.clone(),
                        ttl: 8,
                        repeats: 2,
                        seq_offset: 1000,
                        split_at: 0,
                        split_positions: Vec::new(),
                        disorder: false,
                        seqovl: 0,
                        rnd: false,
                        dupsid: false,
                        rndsni: Vec::new(),
                        tcp_md5: true,
                        tcp_ts_up: false,
                        ack_offset: 0,
                        ip_id_zero: false,
                        badsum: false,
                        auto_ttl: None,
                        tcp_ts_offset: -600_000,
                        tcp_seq_offset: None,
                        tcp_flags_unset_ack: false,
                        template: FakeClientHelloTemplate::default(),
                    })
                    .expect("fake ts"),
                ),
                Some(
                    TlsRecordSplitProfile::with_positions(vec![
                        TlsSplitPosition::SNI,
                        TlsSplitPosition::MID_SLD,
                    ])
                    .expect("split"),
                ),
            )
            .expect("composite"),
        ),
    );
    let seqovl_681 = Strategy::new(
        StrategyId::new("tls_seqovl_681"),
        StrategyProfile::Composite(
            CompositeProfile::new(
                None,
                Some(
                    TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::from_name(
                        "sniext+1",
                    )
                    .expect("sniext+1")])
                    .expect("split")
                    .with_desync(true, 681)
                    .expect("desync")
                    .with_seqovl_pattern(SeqOvlPattern::Google)
                    .expect("pattern"),
                ),
            )
            .expect("composite"),
        ),
    );
    let syndata = Strategy::new(
        StrategyId::new("tls_syndata"),
        StrategyProfile::SynData(SynDataProfile::tls_client_hello(fake_host)),
    );

    let first_cut = 1400_usize;
    let origin = 100_u32;
    let ctx = ApplyContext {
        server_hops: Some(12),
        injector_hops: None,
    };

    // 1. tls_hostfakesplit: held_release_plan_with_context now transforms the
    //    reassembled >1460B ClientHello via held_synthetic_plan, emitting MD5 fake + disordered outputs.
    {
        let flow = key_with_client_port(43_000);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            origin,
            &[&hello[..first_cut], &hello[first_cut..]],
            &[0x10, 0x18],
        );
        let (held_plan, held_tail) = pipeline
            .held_release_plan_with_context(&flow, &hfs, DEFAULT_MSS, ctx)
            .expect("tls_hostfakesplit transforms held ClientHello");
        assert_eq!(held_tail, 0);
        assert!(held_plan.outputs.iter().any(|o| o.impostor));

        let full_pkt = generate::tcp_packet(TLS_PORT, origin, 0x18, &hello);
        let full_view = PacketView::parse(&full_pkt.bytes, &addr).expect("parse full hello");
        let plan = hfs.apply(&full_view);
        assert!(!plan.is_fail_open());
        assert!(
            plan.fake_packets.is_empty(),
            "tls_hostfakesplit interleaves fakes inside plan.outputs"
        );
        let hfs_fakes: Vec<_> = plan.outputs.iter().filter(|o| o.impostor).collect();
        assert!(
            !hfs_fakes.is_empty(),
            "tls_hostfakesplit must emit impostor fake segments in outputs"
        );
        for fake in &hfs_fakes {
            assert_eq!(fake.kind, OutPacketKind::Fake);
            assert_packet_checksums(&fake.bytes, &fake.address, false);
            let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
            let ip_len = usize::from(fake_view.ipv4().header_len);
            let tcp_len = usize::from(fake_view.tcp().expect("tcp").header.header_len);
            assert!(
                has_tcp_md5_option(&fake.bytes[ip_len + 20..ip_len + tcp_len]),
                "tls_hostfakesplit fake must include TCP MD5 option"
            );
        }
        let hfs_real: Vec<_> = plan.outputs.iter().filter(|o| !o.impostor).collect();
        assert!(
            hfs_real.len() >= 2,
            "tls_hostfakesplit must emit split real outputs"
        );
        for output in &hfs_real {
            assert_eq!(output.kind, OutPacketKind::Rewritten);
            assert_packet_checksums(&output.bytes, &output.address, false);
        }
        let segments = release_segments(&plan);
        assert!(
            segments.windows(2).any(|pair| pair[0].0 > pair[1].0),
            "tls_hostfakesplit with disorder_after=true must emit out-of-order segments"
        );
    }

    // 2. tls_fake_ts_md5 over reassembled >1460B ML-KEM + GREASE ECH ClientHello
    //    (segments carry TCP Timestamp option so tcp_ts_offset = -600_000 is applied)
    {
        let flow = key_with_client_port(43_001);
        let mut pipeline = empty_pipeline();
        let ts_val: u32 = 1_000_000;
        let mut ts_opt = [1u8, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        ts_opt[4..8].copy_from_slice(&ts_val.to_be_bytes());
        let tcp_with_ts = |seq: u32, flags: u8, payload: &[u8]| -> PacketRecord {
            let tcp_len = 20 + ts_opt.len();
            let total_len = 20 + tcp_len + payload.len();
            let mut bytes = vec![0u8; total_len];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&u16::try_from(total_len).expect("len").to_be_bytes());
            bytes[8] = 64;
            bytes[9] = adpi_packet::IPPROTO_TCP;
            bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
            bytes[16..20].copy_from_slice(&[1, 1, 1, 1]);
            bytes[20..22].copy_from_slice(&flow.src_port.to_be_bytes());
            bytes[22..24].copy_from_slice(&TLS_PORT.to_be_bytes());
            bytes[24..28].copy_from_slice(&seq.to_be_bytes());
            bytes[32] = u8::try_from(tcp_len / 4).expect("words") << 4;
            bytes[33] = flags;
            bytes[34..36].copy_from_slice(&65_535u16.to_be_bytes());
            bytes[40..40 + ts_opt.len()].copy_from_slice(&ts_opt);
            bytes[40 + ts_opt.len()..].copy_from_slice(payload);
            adpi_packet::fix_ipv4_checksum(&mut bytes).expect("ipv4");
            adpi_packet::fix_tcp_checksum(&mut bytes).expect("tcp");
            PacketRecord::new(bytes, addr)
        };
        let pkt1 = tcp_with_ts(origin, 0x10, &hello[..first_cut]);
        let pkt2 = tcp_with_ts(
            origin + u32::try_from(first_cut).expect("cut fits u32"),
            0x18,
            &hello[first_cut..],
        );
        let mut state = SegmentedClientHello::new(origin, Duration::ZERO, Duration::ZERO);
        let _ = state.observe(None, origin, &hello[..first_cut], 0x10, Duration::ZERO);
        state.start_hold(&pkt1, &hello[..first_cut], 0x10, Duration::ZERO);
        assert_eq!(
            state.observe(
                Some(&pkt2),
                origin + u32::try_from(first_cut).expect("cut fits u32"),
                &hello[first_cut..],
                0x18,
                Duration::ZERO,
            ),
            SegmentedObserve::Complete
        );
        pipeline.segmented_client_hellos.insert(flow, state);

        let (plan, tail_bytes) = pipeline
            .held_release_plan_with_context(&flow, &fake_ts, DEFAULT_MSS, ctx)
            .expect("tls_fake_ts_md5 release plan");
        assert_eq!(tail_bytes, 0);
        assert!(!plan.is_fail_open());
        assert_eq!(plan.fake_packets.len(), 2, "repeats=2 must emit 2 fakes");
        for fake in &plan.fake_packets {
            assert!(fake.impostor);
            assert_eq!(fake.kind, OutPacketKind::Fake);
            assert_packet_checksums(&fake.bytes, &fake.address, false);
            let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
            let ip_len = usize::from(fake_view.ipv4().header_len);
            let tcp_len = usize::from(fake_view.tcp().expect("tcp").header.header_len);
            let opts = &fake.bytes[ip_len + 20..ip_len + tcp_len];
            assert!(
                has_tcp_md5_option(opts),
                "tls_fake_ts_md5 fake must include TCP MD5 option"
            );
            // Verify TSval was shifted by -600_000 (1_000_000 -> 400_000).
            let mut idx = 0;
            let mut found_ts = None;
            while idx < opts.len() {
                match opts[idx] {
                    0 => break,
                    1 => idx += 1,
                    8 if opts.get(idx + 1) == Some(&10) && idx + 10 <= opts.len() => {
                        found_ts = Some(u32::from_be_bytes([
                            opts[idx + 2],
                            opts[idx + 3],
                            opts[idx + 4],
                            opts[idx + 5],
                        ]));
                        break;
                    }
                    _ => idx += usize::from(opts[idx + 1]),
                }
            }
            assert_eq!(
                found_ts,
                Some(400_000),
                "tls_fake_ts_md5 fake must shift TCP TSval by -600_000"
            );
        }
        let mut segments = release_segments(&plan);
        assert!(segments.len() >= 2, "expected sni+midsld split outputs");
        for output in &plan.outputs {
            assert_packet_checksums(&output.bytes, &output.address, false);
            let out_view = PacketView::parse(&output.bytes, &output.address).expect("out parses");
            assert!(out_view.tcp().expect("tcp").payload.len() <= DEFAULT_MSS);
        }
        segments.sort_by_key(|(seq, _, _, _)| *seq);
        let mut expected_seq = origin;
        let mut wire = Vec::new();
        for (seq, payload, _, _) in segments {
            assert_eq!(seq, expected_seq, "contiguous TCP sequence");
            expected_seq =
                expected_seq.wrapping_add(u32::try_from(payload.len()).expect("len fits u32"));
            wire.extend_from_slice(&payload);
        }
        assert_eq!(wire, hello);
    }

    // 3. tls_seqovl_681: held_release_plan_with_context now transforms the
    //    reassembled >1460B ClientHello via held_synthetic_plan, emitting disordered 681B-overlap segments.
    {
        let flow = key_with_client_port(43_002);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            origin,
            &[&hello[..first_cut], &hello[first_cut..]],
            &[0x10, 0x18],
        );
        let (held_plan, held_tail) = pipeline
            .held_release_plan_with_context(&flow, &seqovl_681, DEFAULT_MSS, ctx)
            .expect("tls_seqovl_681 transforms held ClientHello");
        assert_eq!(held_tail, 0);
        assert!(held_plan.outputs.len() >= 2);

        let full_pkt = generate::tcp_packet(TLS_PORT, origin, 0x18, &hello);
        let full_view = PacketView::parse(&full_pkt.bytes, &addr).expect("parse full hello");
        let plan = seqovl_681.apply(&full_view);
        assert!(!plan.is_fail_open());
        assert!(plan.fake_packets.is_empty());
        for output in &plan.outputs {
            assert_packet_checksums(&output.bytes, &output.address, false);
        }
        let segments = release_segments(&plan);
        assert!(segments.len() >= 2, "expected split outputs");
        assert!(
            segments.windows(2).any(|pair| {
                let a = pair[0].0.wrapping_sub(origin) as i32;
                let b = pair[1].0.wrapping_sub(origin) as i32;
                a > b
            }),
            "tls_seqovl_681 with disorder=true must emit out-of-order segments"
        );
        // First logical segment carries 681 bytes of prepended overlap before origin.
        let min_seq_delta = segments
            .iter()
            .map(|(seq, _, _, _)| seq.wrapping_sub(origin) as i32)
            .min()
            .expect("at least one segment");
        assert_eq!(
            min_seq_delta, -681,
            "tls_seqovl_681 must prepend 681-byte overlap before origin seq"
        );
    }

    // 4. tls_syndata fails open (None) on reassembled ClientHello; succeeds only on pure SYN.
    {
        let flow = key_with_client_port(43_003);
        let mut pipeline = empty_pipeline();
        seed_reassembly(
            &mut pipeline,
            flow,
            origin,
            &[&hello[..first_cut], &hello[first_cut..]],
            &[0x10, 0x18],
        );
        assert!(
            pipeline
                .held_release_plan_with_context(&flow, &syndata, DEFAULT_MSS, ctx)
                .is_none(),
            "tls_syndata must return None in held_release_plan_with_context"
        );

        let syn = generate::tcp_packet(TLS_PORT, 10, TCP_FLAG_SYN, b"");
        let syn_view = PacketView::parse(&syn.bytes, &addr).expect("parse syn");
        let syn_plan = syndata.apply(&syn_view);
        assert!(!syn_plan.is_fail_open());
        assert_eq!(syn_plan.outputs.len(), 1);
    }
}
