//! Контрактные тесты стратегий: Direct, TLS record split, TCP split и fake TLS.

use adpi_model::{DomainName, PacketAddr, StrategyId};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, tcp_checksum, PacketView,
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use adpi_strategies::{
    FakeTlsProfile, OutPacketKind, ProfileError, Strategy, StrategyProfile, TcpSplitProfile,
    TlsRecordSplitProfile, TransformPlan,
};

const SRC_IP: [u8; 4] = [203, 0, 113, 10];
const DST_IP: [u8; 4] = [198, 51, 100, 20];
const SRC_PORT: u16 = 50_000;
const DST_PORT: u16 = 443;
const SEQ: u32 = 0x1122_3344;
const ACK: u32 = 0x5566_7788;
const TCP_PSH_ACK: u8 = 0x18;
/// One IPv4 NOP, one NOP and EOL; four bytes keep IHL at 6.
const IP_NOP_OPTIONS: [u8; 4] = [0x01, 0x01, 0x01, 0x00];
/// TCP timestamps padded with two NOPs so data offset is 8 (32 bytes).
const TCP_TIMESTAMP_OPTIONS: [u8; 12] = [
    0x01, 0x01, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
];

fn outbound_addr() -> PacketAddr {
    PacketAddr::outbound()
}

fn ipv4_header(payload_len: usize, protocol: u8) -> Vec<u8> {
    ipv4_header_with_options(payload_len, protocol, &[])
}

fn ipv4_header_with_options(payload_len: usize, protocol: u8, options: &[u8]) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0, "IPv4 options are 32-bit aligned");
    let header_len = 20 + options.len();
    let total_len = u16::try_from(header_len + payload_len).expect("test packet fits IPv4");
    let mut header = vec![0_u8; header_len];
    header[0] = 0x40 | u8::try_from(header_len / 4).expect("IPv4 IHL fits");
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    header[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
    header[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&SRC_IP);
    header[16..20].copy_from_slice(&DST_IP);
    header[20..].copy_from_slice(options);
    header
}

fn tcp_header_with_options(seq: u32, flags: u8, options: &[u8]) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0, "TCP options are 32-bit aligned");
    let header_len = 20 + options.len();
    let mut header = vec![0_u8; header_len];
    header[0..2].copy_from_slice(&SRC_PORT.to_be_bytes());
    header[2..4].copy_from_slice(&DST_PORT.to_be_bytes());
    header[4..8].copy_from_slice(&seq.to_be_bytes());
    header[8..12].copy_from_slice(&ACK.to_be_bytes());
    header[12] = u8::try_from(header_len / 4).expect("TCP data offset fits") << 4;
    header[13] = flags;
    header[14..16].copy_from_slice(&0xffff_u16.to_be_bytes());
    header[20..].copy_from_slice(options);
    header
}

fn tcp_packet_with(payload: &[u8], seq: u32, flags: u8) -> Vec<u8> {
    tcp_packet_with_options(payload, seq, flags, &[], &[])
}

fn tcp_packet_with_options(
    payload: &[u8],
    seq: u32,
    flags: u8,
    ip_options: &[u8],
    tcp_options: &[u8],
) -> Vec<u8> {
    let transport_len = 20 + tcp_options.len() + payload.len();
    let mut packet = ipv4_header_with_options(transport_len, 6, ip_options);
    packet.extend_from_slice(&tcp_header_with_options(seq, flags, tcp_options));
    packet.extend_from_slice(payload);
    fix_ipv4_checksum(&mut packet).expect("ipv4 test packet");
    fix_tcp_checksum(&mut packet).expect("tcp test packet");
    packet
}

fn tcp_packet(payload: &[u8]) -> Vec<u8> {
    tcp_packet_with(payload, SEQ, TCP_PSH_ACK)
}

fn udp_packet(payload: &[u8]) -> Vec<u8> {
    let mut packet = ipv4_header(8 + payload.len(), 17);
    packet.extend_from_slice(&SRC_PORT.to_be_bytes());
    packet.extend_from_slice(&DST_PORT.to_be_bytes());
    packet.extend_from_slice(
        &u16::try_from(8 + payload.len())
            .expect("udp len")
            .to_be_bytes(),
    );
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    let checksum = ipv4_header_checksum(&packet).expect("IPv4 header");
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Собирает минимальный корректный TLS ClientHello с указанным SNI.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend((0..32_u8).map(|value| value.wrapping_mul(7).wrapping_add(0x5a)));
    body.push(0);

    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    let server_name_list_len = 1 + 2 + name.len();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(
        &u16::try_from(2 + server_name_list_len)
            .expect("sni extension fits")
            .to_be_bytes(),
    );
    extensions.extend_from_slice(
        &u16::try_from(server_name_list_len)
            .expect("sni list fits")
            .to_be_bytes(),
    );
    extensions.push(0);
    extensions.extend_from_slice(&u16::try_from(name.len()).expect("sni fits").to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("extensions fit")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).expect("handshake fits");
    let mut handshake = vec![
        0x01,
        ((handshake_len >> 16) & 0xff) as u8,
        ((handshake_len >> 8) & 0xff) as u8,
        (handshake_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);

    let record_len = u16::try_from(handshake.len()).expect("record fits");
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn payload_of(packet: &[u8]) -> Vec<u8> {
    PacketView::parse(packet, &outbound_addr())
        .expect("packet parses")
        .tcp_payload()
        .expect("tcp payload")
        .to_vec()
}

fn seq_of(packet: &[u8]) -> u32 {
    PacketView::parse(packet, &outbound_addr())
        .expect("packet parses")
        .tcp()
        .expect("tcp segment")
        .header
        .seq
}

fn assert_valid_checksums(packet: &[u8]) {
    let expected_ip = ipv4_header_checksum(packet).expect("ipv4 header");
    assert_eq!(
        &packet[10..12],
        &expected_ip.to_be_bytes(),
        "IPv4 checksum must be recalculated"
    );
    let view = PacketView::parse(packet, &outbound_addr()).expect("output parses");
    if view.is_tcp() {
        let expected_tcp = tcp_checksum(packet).expect("tcp checksum");
        let offset = usize::from(view.ipv4().header_len) + 16;
        assert_eq!(
            &packet[offset..offset + 2],
            &expected_tcp.to_be_bytes(),
            "TCP checksum must be recalculated"
        );
    }
}

fn direct() -> Strategy {
    Strategy::new(StrategyId::new("direct"), StrategyProfile::Direct)
}

fn tls_record_split(split_at: usize) -> Strategy {
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(
            TlsRecordSplitProfile::new(split_at).expect("valid tls split profile"),
        ),
    )
}

fn tcp_split(split_at: usize) -> Strategy {
    Strategy::new(
        StrategyId::new("tcp_split"),
        StrategyProfile::TcpSplit(TcpSplitProfile::new(split_at).expect("valid tcp split profile")),
    )
}

fn fake_tls(sni: &str, ttl: u8) -> Strategy {
    Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::new(DomainName::parse(sni).expect("domain"), ttl).expect("profile"),
        ),
    )
}

fn all_strategies() -> Vec<Strategy> {
    let domain = DomainName::parse("www.google.com").expect("domain");
    vec![
        direct(),
        tls_record_split(10),
        tcp_split(7),
        fake_tls("decoy.example", FakeTlsProfile::DEFAULT_TTL),
        Strategy::new(
            StrategyId::new("fake_tls"),
            StrategyProfile::FakeTls(
                FakeTlsProfile::with_split(domain, 8, 6, 1000, 1).expect("shipped profile"),
            ),
        ),
    ]
}

#[test]
fn direct_leaves_bytes_unchanged() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let plan = direct().apply(&view);

    assert_eq!(plan.original.bytes, bytes);
    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.outputs[0].kind, OutPacketKind::Original);
    assert!(!plan.outputs[0].impostor);
    assert!(plan.fake_packets.is_empty());
    assert_eq!(plan.seq_delta, 0);
    assert!(plan.is_fail_open());
}

#[test]
fn tls_record_split_returns_two_contiguous_outputs() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let plan = tls_record_split(10).apply(&view);

    assert_eq!(plan.outputs.len(), 2);
    assert!(plan.fake_packets.is_empty());
    assert_eq!(plan.seq_delta, 0);
    assert_eq!(plan.original.bytes, bytes);

    let first = &plan.outputs[0];
    let second = &plan.outputs[1];
    assert_eq!(first.kind, OutPacketKind::Rewritten);
    assert_eq!(second.kind, OutPacketKind::Rewritten);
    assert!(!first.impostor);
    assert!(!second.impostor);

    let first_payload = payload_of(&first.bytes);
    let second_payload = payload_of(&second.bytes);
    assert_eq!(
        [first_payload.as_slice(), second_payload.as_slice()].concat(),
        payload,
        "split must preserve every original payload byte in order"
    );
    assert_eq!(first_payload.len(), 5 + 10);
    assert_eq!(seq_of(&first.bytes), SEQ);
    assert_eq!(
        seq_of(&second.bytes),
        SEQ.wrapping_add(u32::try_from(first_payload.len()).expect("fits"))
    );
    assert_valid_checksums(&first.bytes);
    assert_valid_checksums(&second.bytes);
}

#[test]
fn tcp_split_returns_two_contiguous_outputs() {
    let payload = client_hello("github.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let plan = tcp_split(7).apply(&view);

    assert_eq!(plan.outputs.len(), 2);
    assert!(plan.fake_packets.is_empty());
    assert_eq!(plan.seq_delta, 0);

    let first_payload = payload_of(&plan.outputs[0].bytes);
    let second_payload = payload_of(&plan.outputs[1].bytes);
    assert_eq!(first_payload.len(), 7);
    assert_eq!(
        [first_payload.as_slice(), second_payload.as_slice()].concat(),
        payload
    );
    assert_eq!(seq_of(&plan.outputs[0].bytes), SEQ);
    assert_eq!(
        seq_of(&plan.outputs[1].bytes),
        SEQ.wrapping_add(u32::try_from(first_payload.len()).expect("fits"))
    );
    assert_valid_checksums(&plan.outputs[0].bytes);
    assert_valid_checksums(&plan.outputs[1].bytes);
}

#[test]
fn tcp_split_preserves_tcp_options_and_rebuilds_lengths() {
    let payload = client_hello("github.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &TCP_TIMESTAMP_OPTIONS);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    assert_eq!(view.ipv4().header_len, 20, "fixture has no IPv4 options");
    assert_eq!(
        view.tcp().expect("tcp segment").header.header_len,
        32,
        "fixture uses data offset 8"
    );

    let plan = tcp_split(7).apply(&view);

    assert_eq!(plan.outputs.len(), 2);
    assert!(plan.fake_packets.is_empty());
    let first_payload = payload_of(&plan.outputs[0].bytes);
    let second_payload = payload_of(&plan.outputs[1].bytes);
    assert_eq!(first_payload.len(), 7);
    assert_eq!(
        [first_payload.as_slice(), second_payload.as_slice()].concat(),
        payload
    );
    assert_eq!(seq_of(&plan.outputs[0].bytes), SEQ);
    assert_eq!(
        seq_of(&plan.outputs[1].bytes),
        SEQ.wrapping_add(u32::try_from(first_payload.len()).expect("fits"))
    );

    for (output, expected_payload) in plan
        .outputs
        .iter()
        .zip([first_payload.as_slice(), second_payload.as_slice()])
    {
        let output_len = usize::from(
            PacketView::parse(&output.bytes, &outbound_addr())
                .expect("output parses")
                .ipv4()
                .header_len,
        );
        let view = PacketView::parse(&output.bytes, &outbound_addr()).expect("output parses");
        let tcp = view.tcp().expect("output tcp");
        assert_eq!(
            view.ipv4().header_len,
            20,
            "IPv4 header must stay optionless"
        );
        assert_eq!(
            tcp.header.header_len, 32,
            "TCP data offset must be preserved"
        );
        assert_eq!(
            &output.bytes[output_len + 20..output_len + 32],
            &TCP_TIMESTAMP_OPTIONS,
            "TCP option bytes must survive rebuild"
        );
        assert_eq!(
            usize::from(view.ipv4().total_len),
            20 + 32 + expected_payload.len(),
            "total length must cover both headers with options and the segment payload"
        );
        assert_eq!(output.bytes.len(), usize::from(view.ipv4().total_len));
        assert_valid_checksums(&output.bytes);
    }
}

#[test]
fn tls_record_split_preserves_ip_and_tcp_options() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet_with_options(
        &payload,
        SEQ,
        TCP_PSH_ACK,
        &IP_NOP_OPTIONS,
        &TCP_TIMESTAMP_OPTIONS,
    );
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    assert_eq!(view.ipv4().header_len, 24, "fixture uses IHL 6");
    assert_eq!(
        view.tcp().expect("tcp segment").header.header_len,
        32,
        "fixture uses data offset 8"
    );

    let plan = tls_record_split(10).apply(&view);

    assert_eq!(plan.outputs.len(), 2);
    assert!(plan.fake_packets.is_empty());
    let first_payload = payload_of(&plan.outputs[0].bytes);
    let second_payload = payload_of(&plan.outputs[1].bytes);
    assert_eq!(first_payload.len(), 5 + 10);
    assert_eq!(
        [first_payload.as_slice(), second_payload.as_slice()].concat(),
        payload
    );
    assert_eq!(seq_of(&plan.outputs[0].bytes), SEQ);
    assert_eq!(
        seq_of(&plan.outputs[1].bytes),
        SEQ.wrapping_add(u32::try_from(first_payload.len()).expect("fits"))
    );

    for (output, expected_payload) in plan
        .outputs
        .iter()
        .zip([first_payload.as_slice(), second_payload.as_slice()])
    {
        let view = PacketView::parse(&output.bytes, &outbound_addr()).expect("output parses");
        let tcp = view.tcp().expect("output tcp");
        assert_eq!(view.ipv4().header_len, 24, "IPv4 IHL must be preserved");
        assert_eq!(
            &output.bytes[20..24],
            &IP_NOP_OPTIONS,
            "IPv4 option bytes must survive rebuild"
        );
        assert_eq!(
            tcp.header.header_len, 32,
            "TCP data offset must be preserved"
        );
        assert_eq!(
            &output.bytes[24 + 20..24 + 32],
            &TCP_TIMESTAMP_OPTIONS,
            "TCP option bytes must survive rebuild"
        );
        assert_eq!(
            usize::from(view.ipv4().total_len),
            24 + 32 + expected_payload.len(),
            "total length must cover both header option blocks and the segment payload"
        );
        assert_eq!(output.bytes.len(), usize::from(view.ipv4().total_len));
        assert_valid_checksums(&output.bytes);
    }
}

#[test]
fn fake_tls_keeps_original_and_adds_impostor() {
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let plan = fake_tls("decoy.example", 3).apply(&view);

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.outputs[0].kind, OutPacketKind::Original);
    assert!(!plan.outputs[0].impostor);
    assert_eq!(plan.fake_packets.len(), 1);
    assert_eq!(plan.seq_delta, 0);

    let fake = &plan.fake_packets[0];
    assert_eq!(fake.kind, OutPacketKind::Fake);
    assert!(fake.impostor);
    assert!(fake.address.impostor);
    assert_eq!(fake.address.direction, outbound_addr().direction);
    assert_eq!(
        fake.bytes[8], 3,
        "fake packet must use the configured low TTL"
    );
    assert_valid_checksums(&fake.bytes);

    let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
    let fake_len =
        u32::try_from(fake_view.tcp_payload().expect("payload").len()).expect("payload fits");
    assert_eq!(
        fake_view.tcp().expect("tcp").header.seq,
        SEQ.wrapping_sub(fake_len + 1),
        "the fake ends immediately before the current segment"
    );
    assert_eq!(fake_view.tcp().expect("tcp").header.src_port, SRC_PORT);
    assert_eq!(fake_view.tcp().expect("tcp").header.dst_port, DST_PORT);
    let fake_payload = fake_view.tcp_payload().expect("tcp payload");
    assert_eq!(fake_payload[0], 0x16);
    assert!(
        fake_payload
            .windows(b"decoy.example".len())
            .any(|window| window == b"decoy.example"),
        "fake ClientHello must carry the configured SNI"
    );
}

#[test]
fn fake_tls_with_seq_offset_places_the_fake_behind_the_data() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let strategy = Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_fooling(
                DomainName::parse("www.google.com").expect("domain"),
                3,
                6,
                1000,
            )
            .expect("profile"),
        ),
    );
    let plan = strategy.apply(&view);

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.fake_packets.len(), 6);
    for fake in &plan.fake_packets {
        assert_eq!(fake.kind, OutPacketKind::Fake);
        assert!(fake.impostor);
        assert_valid_checksums(&fake.bytes);
        assert_eq!(
            fake.bytes[8], 3,
            "the fake uses the configured TTL when placed behind the data"
        );
        let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
        let fake_len = u32::try_from(fake_view.tcp_payload().expect("payload").len())
            .expect("payload length fits");
        assert_eq!(
            fake_view.tcp().expect("tcp").header.seq,
            SEQ.wrapping_sub(fake_len + 1 + 1000),
            "the fake ends before the current segment starts"
        );
    }
}

#[test]
fn fake_tls_sequence_offset_wraps_near_the_start_of_the_space() {
    let payload = client_hello("discord.com");
    let start = 0x0000_0010_u32;
    let bytes = tcp_packet_with_options(
        &payload,
        start,
        TCP_FLAG_ACK,
        &IP_NOP_OPTIONS,
        &TCP_TIMESTAMP_OPTIONS,
    );
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let strategy = Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_fooling(
                DomainName::parse("www.google.com").expect("domain"),
                8,
                2,
                100,
            )
            .expect("profile"),
        ),
    );

    let plan = strategy.apply(&view);

    let fake = &plan.fake_packets[0];
    let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
    let fake_len =
        u32::try_from(fake_view.tcp_payload().expect("payload").len()).expect("payload fits");
    assert_eq!(
        fake_view.tcp().expect("tcp").header.seq,
        start.wrapping_sub(fake_len + 1 + 100),
        "the offset wraps below the start of the sequence space"
    );
}

#[test]
fn fake_tls_repeats_without_split_emit_only_fakes() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let strategy = Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_fooling(
                DomainName::parse("www.google.com").expect("domain"),
                8,
                3,
                0,
            )
            .expect("profile"),
        ),
    );

    let plan = strategy.apply(&view);

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.fake_packets.len(), 3);
}

#[test]
fn fake_tls_inert_split_still_emits_the_fakes() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let strategy = Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_split(
                DomainName::parse("www.google.com").expect("domain"),
                8,
                3,
                0,
                16000,
            )
            .expect("profile"),
        ),
    );

    let plan = strategy.apply(&view);

    assert_eq!(
        plan.outputs.len(),
        1,
        "an offset above the record leaves the real segment intact"
    );
    assert_eq!(plan.fake_packets.len(), 3);
}

#[test]
fn fake_tls_with_split_fragments_the_real_client_hello() {
    let payload = client_hello("www.youtube.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let strategy = Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_split(
                DomainName::parse("www.google.com").expect("domain"),
                8,
                6,
                1000,
                1,
            )
            .expect("profile"),
        ),
    );
    let plan = strategy.apply(&view);

    assert_eq!(plan.fake_packets.len(), 6);
    assert_eq!(plan.outputs.len(), 2);
    assert_valid_checksums(&plan.outputs[0].bytes);
    assert_valid_checksums(&plan.outputs[1].bytes);
    let first = PacketView::parse(&plan.outputs[0].bytes, &plan.outputs[0].address)
        .expect("first output parses");
    let second = PacketView::parse(&plan.outputs[1].bytes, &plan.outputs[1].address)
        .expect("second output parses");
    assert_eq!(first.tcp().expect("tcp").header.seq, SEQ);
    assert_eq!(
        second.tcp().expect("tcp").header.seq,
        SEQ.wrapping_add(6),
        "the split lands after the five-byte record header and one byte"
    );
}

#[test]
fn fake_tls_preserves_ip_and_tcp_options() {
    let payload = client_hello("youtube.com");
    // ACK-only input proves the fake forces PSH|ACK instead of copying the
    // original flags.
    let bytes = tcp_packet_with_options(
        &payload,
        SEQ,
        TCP_FLAG_ACK,
        &IP_NOP_OPTIONS,
        &TCP_TIMESTAMP_OPTIONS,
    );
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    assert_eq!(view.ipv4().header_len, 24, "fixture has IPv4 options");
    assert_eq!(
        view.tcp().expect("tcp segment").header.header_len,
        32,
        "fixture has TCP options"
    );
    assert_eq!(
        view.tcp().expect("tcp segment").header.flags,
        TCP_FLAG_ACK,
        "fixture is ACK-only"
    );

    let plan = fake_tls("decoy.example", 3).apply(&view);

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.fake_packets.len(), 1);

    let fake = &plan.fake_packets[0];
    assert!(fake.impostor && fake.address.impostor);
    assert_eq!(fake.bytes[8], 3, "fake must keep the configured low TTL");
    assert_valid_checksums(&fake.bytes);

    let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
    assert_eq!(fake_view.ipv4().header_len, 24, "IPv4 IHL must survive");
    assert_eq!(
        &fake.bytes[20..24],
        &IP_NOP_OPTIONS,
        "IPv4 option bytes must survive the fake rebuild"
    );
    let fake_tcp = fake_view.tcp().expect("fake tcp");
    assert_eq!(
        fake_tcp.header.header_len, 32,
        "TCP data offset must survive"
    );
    assert_eq!(
        &fake.bytes[24 + 20..24 + 32],
        &TCP_TIMESTAMP_OPTIONS,
        "TCP option bytes must survive the fake rebuild"
    );
    assert_eq!(
        fake_tcp.header.flags, TCP_PSH_ACK,
        "fake flags must be forced to PSH|ACK, not copied from the ACK-only input"
    );
    let fake_payload = fake_view.tcp_payload().expect("fake payload");
    let fake_len = u32::try_from(fake_payload.len()).expect("payload fits");
    assert_eq!(
        fake_view.tcp().expect("tcp").header.seq,
        SEQ.wrapping_sub(fake_len + 1),
        "the fake ends immediately before the current segment"
    );
    assert_eq!(
        usize::from(fake_view.ipv4().total_len),
        24 + 32 + fake_payload.len(),
        "fake total length must cover both header option blocks and the payload"
    );
    assert_eq!(fake.bytes.len(), usize::from(fake_view.ipv4().total_len));
    assert_eq!(fake_payload[0], 0x16);
    assert!(
        fake_payload
            .windows(b"decoy.example".len())
            .any(|window| window == b"decoy.example"),
        "fake ClientHello must carry the configured SNI with options present"
    );
}

#[test]
fn every_strategy_returns_a_valid_plan() {
    let payload = client_hello("twitter.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    for strategy in all_strategies() {
        let plan = strategy.apply(&view);
        assert!(
            !plan.outputs.is_empty(),
            "{} must always produce at least one packet",
            strategy.id
        );
        assert_eq!(
            plan.original.bytes, bytes,
            "{} must retain the original",
            strategy.id
        );
        assert_eq!(
            plan.seq_delta, 0,
            "{} must not shift the stream",
            strategy.id
        );
        for output in &plan.outputs {
            assert_valid_checksums(&output.bytes);
        }
        for fake in &plan.fake_packets {
            assert!(fake.impostor);
            assert_valid_checksums(&fake.bytes);
        }
    }
}

#[test]
fn unsupported_packet_falls_back_to_direct() {
    let udp = udp_packet(b"not tcp");
    let non_tls = tcp_packet(b"GET / HTTP/1.1\r\nHost: example.com");
    let truncated_tls = tcp_packet(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00]);
    let short_payload = tcp_packet(b"x");

    for strategy in all_strategies().into_iter().skip(1) {
        for bytes in [&udp, &non_tls, &truncated_tls, &short_payload] {
            let plan = strategy.apply_bytes(bytes, &outbound_addr());
            assert!(
                plan.is_fail_open(),
                "{} must fail open on unsupported traffic",
                strategy.id
            );
            assert_eq!(plan.outputs[0].bytes.as_slice(), bytes.as_slice());
        }
    }
}

#[test]
fn split_offset_outside_payload_falls_back_to_direct() {
    let payload = client_hello("example.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    for strategy in [tls_record_split(payload.len()), tcp_split(payload.len())] {
        let plan = strategy.apply(&view);
        assert!(
            plan.is_fail_open(),
            "{} must not split when the offset is past the payload",
            strategy.id
        );
        assert_eq!(plan.outputs[0].bytes, bytes);
    }
}

#[test]
fn extreme_split_offsets_are_explicitly_inert() {
    let payload = client_hello("example.com");
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let strategies = [
        (
            "tls_record_split",
            tls_record_split(TlsRecordSplitProfile::MAX_SPLIT_AT),
        ),
        ("tcp_split", tcp_split(TcpSplitProfile::MAX_SPLIT_AT)),
    ];
    for (name, strategy) in strategies {
        let plan = strategy.apply(&view);
        assert!(
            plan.is_fail_open(),
            "{name} must be inert when its maximum offset exceeds the payload"
        );
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(plan.outputs[0].bytes, bytes);
        assert!(plan.fake_packets.is_empty());
    }
}

#[test]
fn tcp_split_splits_http_request_head_once() {
    let payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
    let bytes = tcp_packet(payload);

    let plan = tcp_split(10).apply_bytes(&bytes, &outbound_addr());
    assert_eq!(plan.outputs.len(), 2);
    let first_payload = payload_of(&plan.outputs[0].bytes);
    let second_payload = payload_of(&plan.outputs[1].bytes);
    assert_eq!(first_payload.len(), 10);
    assert_eq!(
        [first_payload.as_slice(), second_payload.as_slice()].concat(),
        payload
    );

    for output in &plan.outputs {
        let view = PacketView::parse(&output.bytes, &output.address).expect("output parses");
        assert!(
            tcp_split(10).apply(&view).is_fail_open(),
            "HTTP split output must not be split again"
        );
    }
}

#[test]
fn split_strategies_ignore_control_flag_segments() {
    let payload = client_hello("discord.com");
    let fixtures = [
        ("tfo_syn", tcp_packet_with(&payload, SEQ, TCP_FLAG_SYN)),
        (
            "fin",
            tcp_packet_with(&payload, SEQ, TCP_FLAG_FIN | TCP_FLAG_ACK),
        ),
        ("rst", tcp_packet_with(&payload, SEQ, TCP_FLAG_RST)),
    ];

    for strategy in [tls_record_split(10), tcp_split(7)] {
        for (name, bytes) in &fixtures {
            let plan = strategy.apply_bytes(bytes, &outbound_addr());
            assert!(
                plan.is_fail_open(),
                "{} must leave {name} unchanged",
                strategy.id
            );
            assert_eq!(plan.outputs.len(), 1);
            assert_eq!(plan.outputs[0].bytes.as_slice(), bytes.as_slice());
            assert_eq!(plan.original.bytes.as_slice(), bytes.as_slice());
        }
    }
}

#[test]
fn fake_tls_ignores_control_flag_segments() {
    let payload = client_hello("discord.com");
    let fixtures = [
        ("tfo_syn", tcp_packet_with(&payload, SEQ, TCP_FLAG_SYN)),
        (
            "fin",
            tcp_packet_with(&payload, SEQ, TCP_FLAG_FIN | TCP_FLAG_ACK),
        ),
        ("rst", tcp_packet_with(&payload, SEQ, TCP_FLAG_RST)),
    ];

    for (name, bytes) in &fixtures {
        let plan = fake_tls("decoy.example", 3).apply_bytes(bytes, &outbound_addr());
        assert!(plan.is_fail_open(), "fake TLS must leave {name} unchanged");
        assert!(
            plan.fake_packets.is_empty(),
            "fake TLS must not inject a fake for {name}"
        );
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(plan.outputs[0].bytes.as_slice(), bytes.as_slice());
        assert_eq!(plan.original.bytes.as_slice(), bytes.as_slice());
    }
}

fn fake_payload(plan: &TransformPlan) -> Vec<u8> {
    let fake = plan.fake_packets.first().expect("fake packet");
    PacketView::parse(&fake.bytes, &fake.address)
        .expect("fake parses")
        .tcp_payload()
        .expect("fake payload")
        .to_vec()
}

fn fake_client_random(payload: &[u8]) -> [u8; 32] {
    // TLS record header (5) + handshake header (4) + legacy version (2).
    payload
        .get(11..43)
        .expect("ClientHello carries a 32-byte random")
        .try_into()
        .expect("random is 32 bytes")
}

#[test]
fn fake_tls_random_depends_on_the_original_packet() {
    let strategy = fake_tls("decoy.example", 3);
    let payload = client_hello("one.example");
    let first = tcp_packet_with(&payload, SEQ, TCP_PSH_ACK);
    let second = tcp_packet_with(&payload, SEQ.wrapping_add(1), TCP_PSH_ACK);

    let first_plan = strategy.apply_bytes(&first, &outbound_addr());
    let repeated_plan = strategy.apply_bytes(&first, &outbound_addr());
    let second_plan = strategy.apply_bytes(&second, &outbound_addr());

    assert_eq!(first_plan.fake_packets.len(), 1);
    assert_eq!(repeated_plan.fake_packets.len(), 1);
    assert_eq!(second_plan.fake_packets.len(), 1);

    let first_random = fake_client_random(&fake_payload(&first_plan));
    let repeated_random = fake_client_random(&fake_payload(&repeated_plan));
    let second_random = fake_client_random(&fake_payload(&second_plan));

    assert_eq!(
        first_random, repeated_random,
        "the same packet must produce the same fake bytes"
    );
    assert_ne!(
        first_random, second_random,
        "different connections must not share one constant ClientHello random"
    );
    assert_eq!(first_random.len(), 32);
    assert!(first_random.iter().any(|byte| *byte != 0));
}

#[test]
fn fake_tls_ttl_cap_is_enforced() {
    let domain = DomainName::parse("example.com").expect("domain");
    let accepted = FakeTlsProfile::new(domain.clone(), 8).expect("ttl 8 must be accepted");
    assert_eq!(accepted.ttl(), 8);
    assert_eq!(
        FakeTlsProfile::new(domain, 9),
        Err(ProfileError::TtlTooLarge)
    );
}

#[test]
fn impostor_packets_are_never_transformed_again() {
    let payload = client_hello("example.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr().with_impostor(true);
    let view = PacketView::parse(&bytes, &addr).expect("packet parses");

    for strategy in all_strategies() {
        assert!(strategy.apply(&view).is_fail_open());
    }
}

#[test]
fn malformed_bytes_fail_open_without_drop() {
    let malformed = [0x45_u8, 0x00, 0x00, 0x40];

    for strategy in all_strategies() {
        let plan = strategy.apply_bytes(&malformed, &outbound_addr());
        assert!(plan.is_fail_open(), "{} must fail open", strategy.id);
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(plan.outputs[0].bytes, malformed);
        assert_eq!(plan.original.bytes, malformed);
    }

    let ipv6 = [0x60_u8; 40];
    assert!(direct().apply_bytes(&ipv6, &outbound_addr()).is_fail_open());
}

#[test]
fn profile_constructors_reject_invalid_parameters() {
    assert!(TcpSplitProfile::new(0).is_err());
    assert!(TcpSplitProfile::new(TcpSplitProfile::MAX_SPLIT_AT + 1).is_err());
    assert!(TlsRecordSplitProfile::new(0).is_err());
    assert!(TlsRecordSplitProfile::new(TlsRecordSplitProfile::MAX_SPLIT_AT + 1).is_err());

    let domain = DomainName::parse("example.com").expect("domain");
    assert!(FakeTlsProfile::new(domain.clone(), 0).is_err());
    assert!(FakeTlsProfile::new(domain.clone(), FakeTlsProfile::MAX_TTL + 1).is_err());
    assert!(FakeTlsProfile::with_fooling(domain.clone(), 3, 0, 0).is_err());
    assert!(
        FakeTlsProfile::with_fooling(domain.clone(), 3, FakeTlsProfile::MAX_REPEATS + 1, 0)
            .is_err()
    );
    assert!(
        FakeTlsProfile::with_fooling(domain.clone(), 3, 1, FakeTlsProfile::MAX_SEQ_OFFSET + 1)
            .is_err()
    );
    assert!(FakeTlsProfile::with_split(
        domain.clone(),
        3,
        1,
        0,
        TlsRecordSplitProfile::MAX_SPLIT_AT + 1
    )
    .is_err());
    assert!(FakeTlsProfile::with_fooling(
        domain.clone(),
        3,
        FakeTlsProfile::MAX_REPEATS,
        FakeTlsProfile::MAX_SEQ_OFFSET
    )
    .is_ok());
    assert!(FakeTlsProfile::with_split(
        domain.clone(),
        3,
        1,
        0,
        TlsRecordSplitProfile::MAX_SPLIT_AT
    )
    .is_ok());
    assert_eq!(
        FakeTlsProfile::new(domain, FakeTlsProfile::DEFAULT_TTL)
            .expect("valid profile")
            .ttl(),
        FakeTlsProfile::DEFAULT_TTL
    );
}
