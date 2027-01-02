//! Контрактные тесты стратегий: Direct, TLS record split, TCP split и fake TLS.

use adpi_model::{DomainName, PacketAddr, StrategyId};
use adpi_packet::{
    client_hello_info, extract_sni, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum,
    tcp_checksum, tcp_timestamp_option, PacketView, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST,
    TCP_FLAG_SYN,
};
use adpi_strategies::{
    mss, quic_fake, ApplyContext, AutoTtl, CompositeProfile, FakeClientHelloTemplate,
    FakeTlsOptions, FakeTlsProfile, IpFragProfile, OutPacketKind, ProfileError, Strategy,
    StrategyProfile, TcpSplitProfile, TlsRecordSplitProfile, TlsSplitPosition, TransformPlan,
    UdpLenProfile,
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
    client_hello_with_session_id(sni, &[])
}

/// Собирает ClientHello с копией session id.
fn client_hello_with_session_id(sni: &str, session_id: &[u8]) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend((0..32_u8).map(|value| value.wrapping_mul(7).wrapping_add(0x5a)));
    body.push(u8::try_from(session_id.len()).expect("session id fits"));
    body.extend_from_slice(session_id);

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

/// Собирает структурно корректный ClientHello без расширений (без SNI).
fn client_hello_without_sni() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend((0..32_u8).map(|value| value.wrapping_mul(13).wrapping_add(0x11)));
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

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

/// Возвращает область TCP-опций пакета (может быть пустой).
fn tcp_options_of(packet: &[u8]) -> Vec<u8> {
    let view = PacketView::parse(packet, &outbound_addr()).expect("packet parses");
    let tcp = view.tcp().expect("tcp segment");
    let start = view.ip_header_len() + 20;
    let end = view.ip_header_len() + usize::from(tcp.header.header_len);
    packet[start..end].to_vec()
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
        let offset = view.ip_header_len() + 16;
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

fn tls_record_split_positions(positions: Vec<TlsSplitPosition>) -> Strategy {
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(
            TlsRecordSplitProfile::with_positions(positions).expect("valid positions"),
        ),
    )
}

/// Baseline fake TLS options: one copy, no split, every modifier off.
fn fake_options(sni: &str) -> FakeTlsOptions {
    FakeTlsOptions {
        sni: DomainName::parse(sni).expect("domain"),
        ttl: 3,
        repeats: 1,
        seq_offset: 0,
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
    }
}

fn fake_tls_with_options(options: FakeTlsOptions) -> Strategy {
    Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::with_options(options).expect("valid fake TLS options"),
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
                FakeTlsProfile::with_split(domain, 8, 2, 1000, 1).expect("shipped profile"),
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

    assert_eq!(plan.original.bytes(), bytes.as_slice());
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
    assert_eq!(plan.original.bytes(), bytes.as_slice());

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
    assert_eq!(
        view.ipv4().expect("IPv4").header_len,
        20,
        "fixture has no IPv4 options"
    );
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
                .expect("IPv4")
                .header_len,
        );
        let view = PacketView::parse(&output.bytes, &outbound_addr()).expect("output parses");
        let tcp = view.tcp().expect("output tcp");
        assert_eq!(
            view.ipv4().expect("IPv4").header_len,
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
            usize::from(view.ipv4().expect("IPv4").total_len),
            20 + 32 + expected_payload.len(),
            "total length must cover both headers with options and the segment payload"
        );
        assert_eq!(output.bytes.len(), view.len());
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
    assert_eq!(
        view.ipv4().expect("IPv4").header_len,
        24,
        "fixture uses IHL 6"
    );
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
        assert_eq!(
            view.ipv4().expect("IPv4").header_len,
            24,
            "IPv4 IHL must be preserved"
        );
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
            usize::from(view.ipv4().expect("IPv4").total_len),
            24 + 32 + expected_payload.len(),
            "total length must cover both header option blocks and the segment payload"
        );
        assert_eq!(output.bytes.len(), view.len());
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
    assert_eq!(
        view.ipv4().expect("IPv4").header_len,
        24,
        "fixture has IPv4 options"
    );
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
    assert_eq!(
        fake_view.ipv4().expect("IPv4").header_len,
        24,
        "IPv4 IHL must survive"
    );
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
        usize::from(fake_view.ipv4().expect("IPv4").total_len),
        24 + 32 + fake_payload.len(),
        "fake total length must cover both header option blocks and the payload"
    );
    assert_eq!(fake.bytes.len(), fake_view.len());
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
            plan.original.bytes(),
            bytes.as_slice(),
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
    let accepted = FakeTlsProfile::new(domain.clone(), 16).expect("ttl 16 must be accepted");
    assert_eq!(accepted.ttl(), 16);
    assert_eq!(
        FakeTlsProfile::new(domain, 17),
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
        assert_eq!(plan.original.bytes(), &malformed[..]);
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

/// Applies a split strategy and returns the TCP payload boundary of every
/// segment after the first, checking contiguity and per-segment sequence.
fn split_boundaries(strategy: &Strategy, bytes: &[u8]) -> Vec<usize> {
    let payload = payload_of(bytes);
    let plan = strategy.apply_bytes(bytes, &outbound_addr());
    assert!(!plan.outputs.is_empty());

    let mut joined = Vec::new();
    let mut boundaries = Vec::new();
    for (index, output) in plan.outputs.iter().enumerate() {
        let segment = payload_of(&output.bytes);
        let start = joined.len();
        let expected_seq =
            SEQ.wrapping_add(u32::try_from(start).expect("payload offset fits in u32"));
        assert_eq!(
            seq_of(&output.bytes),
            expected_seq,
            "segment {index} must start at payload offset {start}"
        );
        assert!(!segment.is_empty(), "segment {index} must not be empty");
        joined.extend_from_slice(&segment);
        if index + 1 < plan.outputs.len() {
            boundaries.push(joined.len());
        }
    }
    assert_eq!(joined, payload, "split must preserve every payload byte");
    boundaries
}

#[test]
fn semantic_split_positions_have_exact_boundaries() {
    // The fixture layout places the host name at payload offset 61.
    type SplitCase = (&'static str, Vec<(Vec<TlsSplitPosition>, Vec<usize>)>);
    let cases: [SplitCase; 3] = [
        (
            "discord.com",
            vec![
                (vec![TlsSplitPosition::SNI], vec![61]),
                (vec![TlsSplitPosition::MID_SLD], vec![64]),
                (vec![TlsSplitPosition::END_HOST], vec![72]),
                (
                    vec![
                        TlsSplitPosition::END_HOST,
                        TlsSplitPosition::SNI,
                        TlsSplitPosition::MID_SLD,
                    ],
                    vec![61, 64, 72],
                ),
            ],
        ),
        (
            "www.youtube.com",
            vec![
                (vec![TlsSplitPosition::MID_SLD], vec![68]),
                (vec![TlsSplitPosition::END_HOST], vec![76]),
                (
                    vec![TlsSplitPosition::SNI, TlsSplitPosition::END_HOST],
                    vec![61, 76],
                ),
            ],
        ),
        (
            "x.com",
            // The single-char SLD label starts exactly at the host start, so
            // sni and midsld collapse into one boundary.
            vec![
                (vec![TlsSplitPosition::MID_SLD], vec![61]),
                (vec![TlsSplitPosition::END_HOST], vec![66]),
                (
                    vec![
                        TlsSplitPosition::SNI,
                        TlsSplitPosition::MID_SLD,
                        TlsSplitPosition::END_HOST,
                    ],
                    vec![61, 66],
                ),
            ],
        ),
    ];

    for (host, profiles) in cases {
        let payload = client_hello(host);
        let bytes = tcp_packet(&payload);
        for (positions, expected) in profiles {
            let strategy = tls_record_split_positions(positions);
            let plan = strategy.apply_bytes(&bytes, &outbound_addr());
            assert_eq!(
                split_boundaries(&strategy, &bytes),
                expected,
                "{host} must split exactly at the semantic boundaries"
            );
            assert_eq!(
                plan.outputs.len(),
                expected.len() + 1,
                "{host} must produce one segment per distinct boundary plus one"
            );
        }
    }
}

#[test]
fn every_split_segment_keeps_checksums_and_only_the_last_carries_psh() {
    let payload = client_hello("www.youtube.com");
    let bytes = tcp_packet_with(&payload, SEQ, TCP_PSH_ACK | TCP_FLAG_ACK);
    let strategy = tls_record_split_positions(vec![
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
        TlsSplitPosition::END_HOST,
    ]);

    let plan = strategy.apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.outputs.len(), 4);
    for (index, output) in plan.outputs.iter().enumerate() {
        assert_valid_checksums(&output.bytes);
        let view = PacketView::parse(&output.bytes, &output.address).expect("output parses");
        let flags = view.tcp().expect("tcp").header.flags;
        if index + 1 == plan.outputs.len() {
            assert_eq!(flags & 0x08, 0x08, "the last segment keeps PSH");
        } else {
            assert_eq!(flags & 0x08, 0, "earlier segments clear PSH");
        }
    }
}

#[test]
fn inert_semantic_position_falls_back_to_direct() {
    // A structurally valid ClientHello without server_name cannot resolve any
    // semantic position: the whole real-split plan must stay Direct.
    let payload = client_hello_without_sni();
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");

    let strategy = tls_record_split_positions(vec![TlsSplitPosition::SNI]);
    let plan = strategy.apply(&view);
    assert!(plan.is_fail_open());
    assert_eq!(plan.outputs[0].bytes, bytes);

    // The same positions on HTTP traffic are inert because no ClientHello is
    // present at all.
    let http = tcp_packet(
        b"GET / HTTP/1.1
Host: example.com

",
    );
    assert!(tls_record_split_positions(vec![TlsSplitPosition::END_HOST])
        .apply_bytes(&http, &outbound_addr())
        .is_fail_open());
}

#[test]
fn inert_semantic_split_on_fake_tls_keeps_the_fakes() {
    // Matches the numeric inert offset: only the real split is dropped, the
    // synthetic copies are still useful.
    let bytes = tcp_packet(&client_hello_without_sni());
    let mut options = fake_options("decoy.example");
    options.split_positions = vec![TlsSplitPosition::SNI];
    options.repeats = 2;

    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].kind, OutPacketKind::Original);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.fake_packets.len(), 2);
}

#[test]
fn fake_tls_split_positions_fragment_the_real_client_hello() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let mut options = fake_options("decoy.example");
    options.split_positions = vec![TlsSplitPosition::MID_SLD, TlsSplitPosition::SNI];

    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.fake_packets.len(), 1);
    assert_eq!(plan.outputs.len(), 3);
    let segments: Vec<Vec<u8>> = plan
        .outputs
        .iter()
        .map(|output| payload_of(&output.bytes))
        .collect();
    assert_eq!(
        [
            segments[0].as_slice(),
            segments[1].as_slice(),
            segments[2].as_slice()
        ]
        .concat(),
        payload
    );
    assert_eq!(segments[0].len(), 61);
    assert_eq!(segments[1].len(), 3);
    assert_eq!(segments[2].len(), payload.len() - 64);
    for output in &plan.outputs {
        assert_valid_checksums(&output.bytes);
    }
}

fn fake_payloads(plan: &TransformPlan) -> Vec<Vec<u8>> {
    plan.fake_packets
        .iter()
        .map(|fake| {
            PacketView::parse(&fake.bytes, &fake.address)
                .expect("fake parses")
                .tcp_payload()
                .expect("fake payload")
                .to_vec()
        })
        .collect()
}

fn random_of(payload: &[u8]) -> [u8; 32] {
    fake_client_random(payload)
}

#[test]
fn rnd_gives_each_fake_copy_its_own_deterministic_random() {
    let bytes = tcp_packet(&client_hello("discord.com"));
    let mut options = fake_options("decoy.example");
    options.repeats = 3;
    options.rnd = true;
    let strategy = fake_tls_with_options(options);

    let first = strategy.apply_bytes(&bytes, &outbound_addr());
    let repeated = strategy.apply_bytes(&bytes, &outbound_addr());
    assert_eq!(first, repeated, "the same input and copy index must agree");

    let payloads = fake_payloads(&first);
    assert_eq!(payloads.len(), 3);
    let randoms: Vec<[u8; 32]> = payloads.iter().map(|payload| random_of(payload)).collect();
    assert_ne!(randoms[0], randoms[1]);
    assert_ne!(randoms[1], randoms[2]);
    assert_ne!(randoms[0], randoms[2]);

    // Every synthetic ClientHello stays structurally valid.
    for payload in payloads {
        let info = client_hello_info(&payload).expect("fake ClientHello parses");
        assert_eq!(info.client_random_offset, 11);
        assert_eq!(info.record_len, payload.len());
        assert_eq!(extract_sni(&payload), Ok("decoy.example"));
    }
}

#[test]
fn dupsid_copies_the_real_session_id() {
    let session_id = [0x3c; 16];
    let bytes = tcp_packet(&client_hello_with_session_id("discord.com", &session_id));
    let mut options = fake_options("decoy.example");
    options.dupsid = true;
    options.repeats = 2;

    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    let payloads = fake_payloads(&plan);
    assert_eq!(payloads.len(), 2);
    for payload in payloads {
        let info = client_hello_info(&payload).expect("fake ClientHello parses");
        assert_eq!(info.session_id_len, session_id.len());
        assert_eq!(
            &payload[info.session_id_offset..info.session_id_offset + info.session_id_len],
            &session_id
        );
    }

    // A real ClientHello without a session id stays valid with an empty one.
    let bytes = tcp_packet(&client_hello("discord.com"));
    let mut options = fake_options("decoy.example");
    options.dupsid = true;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    let payload = &fake_payloads(&plan)[0];
    let info = client_hello_info(payload).expect("fake ClientHello parses");
    assert_eq!(info.session_id_len, 0);
}

#[test]
fn rndsni_picks_a_listed_name_deterministically() {
    let bytes = tcp_packet(&client_hello("discord.com"));
    let mut options = fake_options("decoy.example");
    options.repeats = 4;
    options.rndsni = vec![
        DomainName::parse("host-a.example").expect("domain"),
        DomainName::parse("host-b.example").expect("domain"),
        DomainName::parse("host-c.example").expect("domain"),
    ];
    let strategy = fake_tls_with_options(options);

    let first = strategy.apply_bytes(&bytes, &outbound_addr());
    let repeated = strategy.apply_bytes(&bytes, &outbound_addr());
    assert_eq!(first, repeated);

    let names: Vec<String> = fake_payloads(&first)
        .iter()
        .map(|payload| {
            extract_sni(payload)
                .expect("fake ClientHello carries an SNI")
                .to_owned()
        })
        .collect();
    assert_eq!(names.len(), 4);
    for name in &names {
        assert!(
            ["host-a.example", "host-b.example", "host-c.example"].contains(&name.as_str()),
            "unexpected fake SNI {name}"
        );
    }
    assert!(
        names.iter().any(|name| name != &names[0]),
        "a four-copy burst must not be forced to one constant name: {names:?}"
    );
}

#[test]
fn tcp_md5_appends_a_padded_deterministic_option() {
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &TCP_TIMESTAMP_OPTIONS);
    let original_options = tcp_options_of(&bytes);
    let mut options = fake_options("decoy.example");
    options.repeats = 2;
    options.tcp_md5 = true;
    let strategy = fake_tls_with_options(options);

    let plan = strategy.apply_bytes(&bytes, &outbound_addr());
    let repeated = strategy.apply_bytes(&bytes, &outbound_addr());
    assert_eq!(plan, repeated);

    let mut digests = Vec::new();
    for (copy, fake) in plan.fake_packets.iter().enumerate() {
        assert_valid_checksums(&fake.bytes);
        let fake_options = tcp_options_of(&fake.bytes);
        assert_eq!(fake_options.len() % 4, 0, "option area stays aligned");
        assert_eq!(
            &fake_options[..original_options.len()],
            original_options.as_slice(),
            "mock copy {copy} keeps the captured options before the MD5 option"
        );
        assert_eq!(fake_options[original_options.len()], 19, "option kind");
        assert_eq!(
            fake_options[original_options.len() + 1],
            18,
            "option length"
        );
        let digest_start = original_options.len() + 2;
        let digest = &fake_options[digest_start..digest_start + 16];
        assert!(digest.iter().any(|byte| *byte != 0));
        digests.push(digest.to_vec());

        let fake_view = PacketView::parse(&fake.bytes, &fake.address).expect("fake parses");
        let expected_header_len = 20 + fake_options.len();
        assert_eq!(
            usize::from(fake_view.tcp().expect("tcp").header.header_len),
            expected_header_len,
            "data offset must cover the enlarged option area"
        );
    }
    assert_ne!(
        digests[0], digests[1],
        "the digest depends on the copy index"
    );
}

#[test]
fn tcp_md5_trims_trailing_nop_padding_to_fit() {
    // MSS (4) + timestamp (10) + 26 NOPs = the full 40-byte option area.
    let mut options = vec![
        0x02, 0x04, 0x05, 0xb4, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    ];
    options.extend(std::iter::repeat_n(0x01, 26));
    assert_eq!(options.len(), 40);
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &options);

    let mut fake_opts = fake_options("decoy.example");
    fake_opts.tcp_md5 = true;
    let plan = fake_tls_with_options(fake_opts).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.fake_packets.len(), 1);
    let fake_options = tcp_options_of(&plan.fake_packets[0].bytes);
    assert_eq!(fake_options.len(), 32);
    assert_eq!(
        &fake_options[..14],
        &options[..14],
        "logical options survive trimming"
    );
    assert_eq!(fake_options[14], 19, "MD5 option kind");
    assert_eq!(fake_options[15], 18, "MD5 option length");
    assert_valid_checksums(&plan.fake_packets[0].bytes);
}

#[test]
fn tcp_md5_that_does_not_fit_fails_closed_to_direct() {
    // Ten MSS options fill the option area with no trailing NOP padding left
    // to trim, so an 18-byte MD5 option cannot be added.
    let mut options = Vec::new();
    for _ in 0..10 {
        options.extend_from_slice(&[0x02, 0x04, 0x05, 0xb4]);
    }
    assert_eq!(options.len(), 40);
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &options);

    let mut fake_opts = fake_options("decoy.example");
    fake_opts.tcp_md5 = true;
    fake_opts.repeats = 2;
    let plan = fake_tls_with_options(fake_opts).apply_bytes(&bytes, &outbound_addr());

    assert!(
        plan.is_fail_open(),
        "a requested tcp_md5 that cannot fit must not be silently omitted"
    );
    assert!(plan.fake_packets.is_empty());
}

#[test]
fn dupsid_without_sni_keeps_the_fakes_with_an_empty_session_id() {
    // A structurally valid ClientHello without server_name has no offset
    // information for dupsid; the safe fallback is an empty session id, not
    // dropping the synthetic copies.
    let bytes = tcp_packet(&client_hello_without_sni());
    let mut fake_opts = fake_options("decoy.example");
    fake_opts.dupsid = true;
    fake_opts.repeats = 2;

    let plan = fake_tls_with_options(fake_opts).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].bytes, bytes);
    assert_eq!(plan.fake_packets.len(), 2);
    for payload in fake_payloads(&plan) {
        let info = client_hello_info(&payload).expect("fake ClientHello parses");
        assert_eq!(info.session_id_len, 0);
    }
}

#[test]
fn tcp_ts_up_moves_the_timestamp_to_the_first_position() {
    // MSS (4) + timestamp (10) + EOL (1) + NOP (1).
    const OPTIONS: [u8; 16] = [
        0x02, 0x04, 0x05, 0xb4, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x01,
    ];
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &OPTIONS);
    assert_eq!(tcp_options_of(&bytes), OPTIONS);

    let mut options = fake_options("decoy.example");
    options.tcp_ts_up = true;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    let fake_options = tcp_options_of(&plan.fake_packets[0].bytes);

    assert_eq!(fake_options.len() % 4, 0);
    assert_eq!(&fake_options[..2], &[0x08, 0x0a], "timestamp is first");
    assert_eq!(
        &fake_options[2..10],
        &[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02]
    );
    assert_eq!(&fake_options[10..14], &[0x02, 0x04, 0x05, 0xb4], "MSS kept");
    assert_valid_checksums(&plan.fake_packets[0].bytes);
}

#[test]
fn tcp_ts_up_without_a_timestamp_keeps_the_options_unchanged() {
    // MSS only: no kind-8 option, so the fake header must copy the bytes.
    const OPTIONS: [u8; 4] = [0x02, 0x04, 0x05, 0xb4];
    let payload = client_hello("youtube.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &OPTIONS);

    let mut options = fake_options("decoy.example");
    options.tcp_ts_up = true;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(tcp_options_of(&plan.fake_packets[0].bytes), OPTIONS);
}

#[test]
fn ack_offset_is_signed_and_wraps() {
    let payload = client_hello("discord.com");
    let mut bytes = tcp_packet(&payload);
    let ip_header_len = usize::from(
        PacketView::parse(&bytes, &outbound_addr())
            .expect("packet parses")
            .ipv4()
            .expect("IPv4")
            .header_len,
    );
    let starting_ack = 5_u32;
    bytes[ip_header_len + 8..ip_header_len + 12].copy_from_slice(&starting_ack.to_be_bytes());
    fix_ipv4_checksum(&mut bytes).expect("ipv4");
    fix_tcp_checksum(&mut bytes).expect("tcp");

    let mut options = fake_options("decoy.example");
    options.ack_offset = -10;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    let fake = PacketView::parse(&plan.fake_packets[0].bytes, &plan.fake_packets[0].address)
        .expect("fake parses");
    assert_eq!(
        fake.tcp().expect("tcp").header.ack,
        starting_ack.wrapping_add_signed(-10),
        "a negative offset subtracts with u32 wrap"
    );
    assert_eq!(
        fake.tcp().expect("tcp").header.flags & TCP_FLAG_ACK,
        TCP_FLAG_ACK
    );
    assert_valid_checksums(&plan.fake_packets[0].bytes);
}

#[test]
fn absent_modifiers_keep_the_fake_bytes_identical_to_the_legacy_profile() {
    let bytes = tcp_packet(&client_hello("discord.com"));
    let legacy = fake_tls("decoy.example", 3).apply_bytes(&bytes, &outbound_addr());
    let explicit =
        fake_tls_with_options(fake_options("decoy.example")).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(legacy, explicit);
    assert_eq!(legacy.fake_packets.len(), 1);
    assert_eq!(
        tcp_options_of(&legacy.fake_packets[0].bytes),
        tcp_options_of(&bytes),
        "without tcp_md5 and tcp_ts_up the option bytes stay untouched"
    );
}

#[test]
fn fake_tls_profile_constructors_validate_new_parameters() {
    let domain = DomainName::parse("example.com").expect("domain");
    assert_eq!(
        FakeTlsProfile::with_split_positions(domain.clone(), 3, 1, 0, Vec::new()),
        Err(ProfileError::SplitPositionsEmpty)
    );
    assert_eq!(
        FakeTlsProfile::with_options(FakeTlsOptions {
            sni: domain.clone(),
            ttl: 3,
            repeats: 1,
            seq_offset: 0,
            split_at: 1,
            split_positions: vec![TlsSplitPosition::SNI],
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
        }),
        Err(ProfileError::SplitConflict)
    );
    assert_eq!(
        FakeTlsProfile::with_options(FakeTlsOptions {
            sni: domain.clone(),
            ttl: 3,
            repeats: 1,
            seq_offset: 0,
            split_at: 0,
            split_positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 65_536,
            ip_id_zero: false,
            badsum: false,
            auto_ttl: None,
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
            template: FakeClientHelloTemplate::default(),
        }),
        Err(ProfileError::AckOffsetTooLarge)
    );
    assert_eq!(
        TlsRecordSplitProfile::with_positions(Vec::new()),
        Err(ProfileError::SplitPositionsEmpty)
    );
}

fn tls_record_split_desync(split_at: usize, disorder: bool, seqovl: usize) -> Strategy {
    let profile = TlsRecordSplitProfile::new(split_at)
        .expect("valid tls split profile")
        .with_desync(disorder, seqovl)
        .expect("valid desync parameters");
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(profile),
    )
}

fn tls_record_split_positions_desync(
    positions: Vec<TlsSplitPosition>,
    disorder: bool,
    seqovl: usize,
) -> Strategy {
    let profile = TlsRecordSplitProfile::with_positions(positions)
        .expect("valid positions")
        .with_desync(disorder, seqovl)
        .expect("valid desync parameters");
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(profile),
    )
}

fn flags_of(packet: &[u8]) -> u8 {
    PacketView::parse(packet, &outbound_addr())
        .expect("packet parses")
        .tcp()
        .expect("tcp segment")
        .header
        .flags
}

/// Reassembles plan outputs by sequence number and proves the receiver sees
/// exactly the original payload: every segment starts at its sequence offset,
/// overlapping bytes are identical, and sequence order has no gaps.
fn assert_stream_consistent(plan: &TransformPlan, payload: &[u8], base_seq: u32) {
    let mut assembled: Vec<Option<u8>> = vec![None; payload.len()];
    for output in &plan.outputs {
        assert_eq!(output.kind, OutPacketKind::Rewritten);
        let offset = usize::try_from(seq_of(&output.bytes).wrapping_sub(base_seq))
            .expect("sequence offset fits usize");
        let segment = payload_of(&output.bytes);
        assert!(!segment.is_empty(), "a segment must not be empty");
        assert!(
            offset + segment.len() <= payload.len(),
            "segment at {offset} runs past the payload end"
        );
        for (index, byte) in segment.iter().enumerate() {
            match assembled[offset + index] {
                Some(existing) => assert_eq!(
                    existing,
                    *byte,
                    "overlapping bytes must be identical at offset {}",
                    offset + index
                ),
                None => assembled[offset + index] = Some(*byte),
            }
        }
    }
    let assembled: Vec<u8> = assembled
        .into_iter()
        .enumerate()
        .map(|(index, byte)| byte.unwrap_or_else(|| panic!("gap at payload offset {index}")))
        .collect();
    assert_eq!(
        assembled, payload,
        "sequence order must rebuild the payload"
    );
}

/// Checks the exact segment ranges: the first starts at the payload start and
/// every later segment starts seqovl bytes before its boundary, repeating the
/// identical bytes of the previous segment.
fn assert_seqovl_layout(plan: &TransformPlan, payload: &[u8], boundaries: &[usize], seqovl: usize) {
    let mut ordered: Vec<(usize, &[u8])> = plan
        .outputs
        .iter()
        .map(|output| {
            let offset = usize::try_from(seq_of(&output.bytes).wrapping_sub(SEQ))
                .expect("sequence offset fits usize");
            (offset, output.bytes.as_slice())
        })
        .collect();
    ordered.sort_by_key(|(offset, _)| *offset);
    assert_eq!(ordered.len(), boundaries.len() + 1);
    for (index, (offset, bytes)) in ordered.iter().enumerate() {
        let start = if index == 0 {
            0
        } else {
            boundaries[index - 1] - seqovl
        };
        let end = boundaries.get(index).copied().unwrap_or(payload.len());
        assert_eq!(*offset, start, "segment {index} must start at {start}");
        assert_eq!(
            payload_of(bytes),
            payload[start..end],
            "segment {index} must repeat the previous {seqovl} bytes and continue"
        );
    }
}

fn assert_only_the_payload_end_carries_psh(plan: &TransformPlan, payload_len: usize) {
    for (index, output) in plan.outputs.iter().enumerate() {
        let offset = usize::try_from(seq_of(&output.bytes).wrapping_sub(SEQ))
            .expect("sequence offset fits usize");
        let ends_payload = offset + payload_of(&output.bytes).len() == payload_len;
        let psh = flags_of(&output.bytes) & 0x08 != 0;
        assert_eq!(
            psh, ends_payload,
            "segment {index} must carry PSH only when it ends the payload"
        );
    }
}

#[test]
fn default_desync_parameters_keep_the_split_bytes_identical() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let legacy = tls_record_split(10).apply_bytes(&bytes, &outbound_addr());
    let explicit = tls_record_split_desync(10, false, 0).apply_bytes(&bytes, &outbound_addr());
    assert_eq!(legacy, explicit);

    let positions = vec![TlsSplitPosition::SNI, TlsSplitPosition::END_HOST];
    let legacy =
        tls_record_split_positions(positions.clone()).apply_bytes(&bytes, &outbound_addr());
    let explicit = tls_record_split_positions_desync(positions, false, 0)
        .apply_bytes(&bytes, &outbound_addr());
    assert_eq!(legacy, explicit);

    let mut options = fake_options("decoy.example");
    options.split_at = 1;
    let legacy = fake_tls_with_options(options.clone()).apply_bytes(&bytes, &outbound_addr());
    options.disorder = false;
    options.seqovl = 0;
    let explicit = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    assert_eq!(legacy, explicit);
}

#[test]
fn numeric_split_stream_reassembles_and_disorder_reverses_the_send_order() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let contiguous = tls_record_split_desync(10, false, 0).apply_bytes(&bytes, &outbound_addr());
    assert_stream_consistent(&contiguous, &payload, SEQ);
    assert_eq!(
        usize::try_from(seq_of(&contiguous.outputs[0].bytes).wrapping_sub(SEQ)).expect("offset"),
        0
    );
    assert_eq!(
        usize::try_from(seq_of(&contiguous.outputs[1].bytes).wrapping_sub(SEQ)).expect("offset"),
        15,
        "the numeric split lands after the record header and ten bytes"
    );
    assert_only_the_payload_end_carries_psh(&contiguous, payload.len());

    let disorder = tls_record_split_desync(10, true, 0).apply_bytes(&bytes, &outbound_addr());
    assert_eq!(disorder.outputs.len(), 2);
    assert_stream_consistent(&disorder, &payload, SEQ);
    assert_eq!(
        usize::try_from(seq_of(&disorder.outputs[0].bytes).wrapping_sub(SEQ)).expect("offset"),
        15,
        "with disorder the last logical segment is sent first"
    );
    assert_eq!(
        usize::try_from(seq_of(&disorder.outputs[1].bytes).wrapping_sub(SEQ)).expect("offset"),
        0
    );
    assert_only_the_payload_end_carries_psh(&disorder, payload.len());
    assert_ne!(
        flags_of(&disorder.outputs[0].bytes) & 0x08,
        0,
        "the segment sent first still ends the payload"
    );
    assert_eq!(flags_of(&disorder.outputs[1].bytes) & 0x08, 0);
}

#[test]
fn semantic_multiple_positions_stream_reassembles_without_desync() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let strategy = tls_record_split_positions(vec![
        TlsSplitPosition::END_HOST,
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
    ]);

    let plan = strategy.apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.outputs.len(), 4);
    assert_stream_consistent(&plan, &payload, SEQ);
    assert_only_the_payload_end_carries_psh(&plan, payload.len());
}

#[test]
fn seqovl_overlaps_every_boundary_with_identical_bytes() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let boundaries = [61_usize, 64, 72];

    for seqovl in [1_usize, 2, 3] {
        let plan = tls_record_split_positions_desync(
            vec![
                TlsSplitPosition::SNI,
                TlsSplitPosition::MID_SLD,
                TlsSplitPosition::END_HOST,
            ],
            false,
            seqovl,
        )
        .apply_bytes(&bytes, &outbound_addr());

        assert_eq!(plan.outputs.len(), boundaries.len() + 1);
        assert_stream_consistent(&plan, &payload, SEQ);
        assert_seqovl_layout(&plan, &payload, &boundaries, seqovl);
        assert_only_the_payload_end_carries_psh(&plan, payload.len());
        for output in &plan.outputs {
            assert_valid_checksums(&output.bytes);
        }
    }
}

#[test]
fn seqovl_applies_to_each_boundary_separately() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    for (position, boundary) in [
        (TlsSplitPosition::SNI, 61_usize),
        (TlsSplitPosition::MID_SLD, 64),
        (TlsSplitPosition::END_HOST, 72),
    ] {
        let plan = tls_record_split_positions_desync(vec![position], false, 4)
            .apply_bytes(&bytes, &outbound_addr());
        assert_eq!(plan.outputs.len(), 2);
        assert_stream_consistent(&plan, &payload, SEQ);
        assert_seqovl_layout(&plan, &payload, &[boundary], 4);
        assert_only_the_payload_end_carries_psh(&plan, payload.len());
    }
}

#[test]
fn disorder_and_seqovl_combine_on_numeric_and_semantic_splits() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let numeric = tls_record_split_desync(10, true, 4).apply_bytes(&bytes, &outbound_addr());
    assert_stream_consistent(&numeric, &payload, SEQ);
    assert_seqovl_layout(&numeric, &payload, &[15], 4);
    assert_eq!(
        usize::try_from(seq_of(&numeric.outputs[0].bytes).wrapping_sub(SEQ)).expect("offset"),
        11,
        "disorder sends the last logical segment first, starting four bytes earlier"
    );
    assert_eq!(
        usize::try_from(seq_of(&numeric.outputs[1].bytes).wrapping_sub(SEQ)).expect("offset"),
        0,
        "the first logical segment still starts at the payload start"
    );

    let semantic = tls_record_split_positions_desync(
        vec![TlsSplitPosition::SNI, TlsSplitPosition::END_HOST],
        true,
        5,
    )
    .apply_bytes(&bytes, &outbound_addr());
    assert_stream_consistent(&semantic, &payload, SEQ);
    assert_seqovl_layout(&semantic, &payload, &[61, 72], 5);
    assert_eq!(
        usize::try_from(seq_of(&semantic.outputs[0].bytes).wrapping_sub(SEQ)).expect("offset"),
        67,
        "the last logical segment is sent first, starting five bytes earlier"
    );
    assert_only_the_payload_end_carries_psh(&semantic, payload.len());
}

#[test]
fn fake_tls_inherits_disorder_and_seqovl_for_the_real_split() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let mut options = fake_options("decoy.example");
    options.split_at = 1;
    options.repeats = 2;
    options.disorder = true;
    options.seqovl = 4;

    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.fake_packets.len(), 2);
    assert!(plan.fake_packets.iter().all(|fake| fake.impostor));
    assert_eq!(plan.outputs.len(), 2, "the real ClientHello is still split");
    assert_stream_consistent(&plan, &payload, SEQ);
    assert_seqovl_layout(&plan, &payload, &[6], 4);
    assert_eq!(
        usize::try_from(seq_of(&plan.outputs[0].bytes).wrapping_sub(SEQ)).expect("offset"),
        2,
        "the fakes go first, then the reversed real segments start four bytes earlier"
    );
    assert_only_the_payload_end_carries_psh(&plan, payload.len());
    for output in &plan.outputs {
        assert_valid_checksums(&output.bytes);
    }
}

#[test]
fn seqovl_that_cannot_fit_before_the_first_boundary_fails_open() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    // split_at = 1 leaves a six-byte first segment; an eight-byte overlap
    // cannot start before the payload, so the packet must stay unchanged.
    let numeric = tls_record_split_desync(1, true, 8).apply_bytes(&bytes, &outbound_addr());
    assert!(numeric.is_fail_open());
    assert_eq!(numeric.outputs[0].bytes, bytes);

    let semantic = tls_record_split_positions_desync(vec![TlsSplitPosition::SNI], false, 62)
        .apply_bytes(&bytes, &outbound_addr());
    assert!(
        semantic.is_fail_open(),
        "a 61-byte first segment cannot hold 62 bytes of overlap"
    );
}

#[test]
fn desync_profiles_reject_invalid_parameters() {
    let domain = DomainName::parse("example.com").expect("domain");

    assert_eq!(
        TlsRecordSplitProfile::new(1)
            .expect("profile")
            .with_desync(false, TlsRecordSplitProfile::MAX_SEQOVL + 1),
        Err(ProfileError::SeqOvlTooLarge)
    );
    assert_eq!(
        TlsRecordSplitProfile::new(1)
            .expect("profile")
            .with_desync(true, TlsRecordSplitProfile::MAX_SEQOVL)
            .expect("the maximum overlap is accepted")
            .seqovl(),
        TlsRecordSplitProfile::MAX_SEQOVL
    );

    let mut without_split = fake_options("decoy.example");
    without_split.seqovl = 1;
    assert_eq!(
        FakeTlsProfile::with_options(without_split),
        Err(ProfileError::SeqOvlWithoutSplit)
    );

    let mut too_large = fake_options("decoy.example");
    too_large.split_at = 1;
    too_large.seqovl = TlsRecordSplitProfile::MAX_SEQOVL + 1;
    assert_eq!(
        FakeTlsProfile::with_options(too_large),
        Err(ProfileError::SeqOvlTooLarge)
    );

    let profile = FakeTlsProfile::with_split(domain, 3, 1, 0, 1).expect("split profile");
    assert!(!profile.disorder());
    assert_eq!(profile.seqovl(), 0);
}

/// Собирает композицию из проверенных шагов.
fn composite_strategy(
    fake: Option<FakeTlsProfile>,
    split: Option<TlsRecordSplitProfile>,
) -> Strategy {
    Strategy::new(
        StrategyId::new("composite"),
        StrategyProfile::Composite(
            CompositeProfile::new(fake, split).expect("valid composite profile"),
        ),
    )
}

/// Fake-параметры шага без реального split.
fn composite_fake_profile(sni: &str) -> FakeTlsProfile {
    FakeTlsProfile::with_options(FakeTlsOptions {
        sni: DomainName::parse(sni).expect("domain"),
        ttl: 8,
        repeats: 6,
        seq_offset: 1000,
        split_at: 0,
        split_positions: Vec::new(),
        disorder: false,
        seqovl: 0,
        rnd: true,
        dupsid: true,
        rndsni: vec![
            DomainName::parse("a.example").expect("domain"),
            DomainName::parse("b.example").expect("domain"),
        ],
        tcp_md5: true,
        tcp_ts_up: true,
        ack_offset: -5,
        ip_id_zero: false,
        badsum: false,
        auto_ttl: None,
        tcp_ts_offset: 0,
        tcp_seq_offset: None,
        tcp_flags_unset_ack: false,
        template: FakeClientHelloTemplate::default(),
    })
    .expect("valid fake step")
}

#[test]
fn fake_repeats_two_emits_two_fake_packets() {
    // Параметры повторяют шипнутый профиль: две копии, ttl 8, сдвиг 1000,
    // разрез сразу после record header.
    let mut options = fake_options("www.google.com");
    options.ttl = 8;
    options.repeats = 2;
    options.seq_offset = 1000;
    options.split_at = 1;
    let bytes = tcp_packet(&client_hello("discord.com"));
    let view = PacketView::parse(&bytes, &outbound_addr()).expect("packet parses");
    let plan = fake_tls_with_options(options).apply(&view);
    assert_eq!(
        plan.fake_packets.len(),
        2,
        "the shipped profile sends exactly two copies"
    );
    assert_eq!(
        plan.outputs.len(),
        2,
        "the real ClientHello is split after the record header"
    );
}

#[test]
fn composite_fake_and_split_is_byte_identical_to_tls_fake_sni() {
    let flat = fake_tls_with_options(FakeTlsOptions {
        sni: DomainName::parse("www.google.com").expect("domain"),
        ttl: 8,
        repeats: 6,
        seq_offset: 1000,
        split_at: 0,
        split_positions: vec![TlsSplitPosition::MID_SLD],
        disorder: true,
        seqovl: 16,
        rnd: true,
        dupsid: true,
        rndsni: vec![
            DomainName::parse("a.example").expect("domain"),
            DomainName::parse("b.example").expect("domain"),
        ],
        tcp_md5: true,
        tcp_ts_up: true,
        ack_offset: -5,
        ip_id_zero: false,
        badsum: false,
        auto_ttl: None,
        tcp_ts_offset: 0,
        tcp_seq_offset: None,
        tcp_flags_unset_ack: false,
        template: FakeClientHelloTemplate::default(),
    });
    let split = TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::MID_SLD])
        .expect("pos")
        .with_desync(true, 16)
        .expect("desync");
    let composite = composite_strategy(Some(composite_fake_profile("www.google.com")), Some(split));

    let bytes = tcp_packet(&client_hello("discord.com"));
    let addr = outbound_addr();
    let expected = flat.apply_bytes(&bytes, &addr);
    let actual = composite.apply_bytes(&bytes, &addr);

    assert_eq!(
        actual, expected,
        "the composite must build the identical transform plan"
    );
    assert_eq!(
        actual.fake_packets.len(),
        6,
        "fakes come from the fake step"
    );
    assert_eq!(actual.outputs.len(), 2, "outputs come from the split step");
    assert_eq!(composite.chain(), vec!["fake", "split"]);
}

#[test]
fn composite_split_only_matches_the_flat_split() {
    let bytes = tcp_packet(&client_hello("discord.com"));
    let addr = outbound_addr();
    let profiles = [
        TlsRecordSplitProfile::new(1).expect("numeric"),
        TlsRecordSplitProfile::with_positions(vec![
            TlsSplitPosition::SNI,
            TlsSplitPosition::END_HOST,
        ])
        .expect("positions")
        .with_desync(true, 8)
        .expect("desync"),
    ];

    for profile in profiles {
        let flat = Strategy::new(
            StrategyId::new("tls_split"),
            StrategyProfile::TlsRecordSplit(profile.clone()),
        );
        let composite = composite_strategy(None, Some(profile));
        assert_eq!(
            composite.apply_bytes(&bytes, &addr),
            flat.apply_bytes(&bytes, &addr)
        );
        assert_eq!(composite.chain(), vec!["split"]);
    }
}

#[test]
fn composite_fake_only_matches_the_flat_fake() {
    let flat = fake_tls_with_options(FakeTlsOptions {
        sni: DomainName::parse("www.google.com").expect("domain"),
        ttl: 8,
        repeats: 6,
        seq_offset: 1000,
        split_at: 0,
        split_positions: Vec::new(),
        disorder: false,
        seqovl: 0,
        rnd: true,
        dupsid: true,
        rndsni: vec![
            DomainName::parse("a.example").expect("domain"),
            DomainName::parse("b.example").expect("domain"),
        ],
        tcp_md5: true,
        tcp_ts_up: true,
        ack_offset: -5,
        ip_id_zero: false,
        badsum: false,
        auto_ttl: None,
        tcp_ts_offset: 0,
        tcp_seq_offset: None,
        tcp_flags_unset_ack: false,
        template: FakeClientHelloTemplate::default(),
    });
    let composite = composite_strategy(Some(composite_fake_profile("www.google.com")), None);

    let bytes = tcp_packet(&client_hello("discord.com"));
    let addr = outbound_addr();
    let expected = flat.apply_bytes(&bytes, &addr);
    let actual = composite.apply_bytes(&bytes, &addr);

    assert_eq!(actual, expected);
    assert_eq!(actual.fake_packets.len(), 6);
    assert_eq!(actual.outputs.len(), 1);
    assert_eq!(actual.outputs[0].kind, OutPacketKind::Original);
    assert_eq!(composite.chain(), vec!["fake"]);
}

#[test]
fn composite_fails_open_without_dropping_the_original() {
    let split =
        TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::MID_SLD]).expect("pos");
    let composite = composite_strategy(Some(composite_fake_profile("www.google.com")), Some(split));
    let addr = outbound_addr();

    let malformed = [0x45_u8, 0x00, 0x00, 0x40];
    for bytes in [&malformed[..], &[][..]] {
        let plan = composite.apply_bytes(bytes, &addr);
        assert!(plan.is_fail_open(), "malformed input must fail open");
        assert_eq!(plan.outputs[0].bytes, bytes);
        assert_eq!(plan.original.bytes(), bytes);
    }

    let http = tcp_packet(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n");
    assert!(composite.apply_bytes(&http, &addr).is_fail_open());

    let payload = client_hello("discord.com");
    let control = tcp_packet_with(&payload, SEQ, TCP_FLAG_SYN | TCP_FLAG_ACK);
    let plan = composite.apply_bytes(&control, &addr);
    assert!(plan.is_fail_open(), "control flags must fail open");
    assert_eq!(plan.outputs[0].bytes, control);

    let impostor_addr = addr.with_impostor(true);
    let bytes = tcp_packet(&payload);
    let view = PacketView::parse(&bytes, &impostor_addr).expect("packet");
    assert!(composite.apply(&view).is_fail_open());
}

#[test]
fn composite_profile_rejects_empty_and_fake_with_split() {
    let domain = DomainName::parse("example.com").expect("domain");
    assert!(CompositeProfile::new(None, None).is_err());

    let fake_with_split = FakeTlsProfile::with_split(domain.clone(), 3, 1, 0, 1).expect("profile");
    assert!(CompositeProfile::new(Some(fake_with_split), None).is_err());

    let fake = FakeTlsProfile::new(domain, 3).expect("profile");
    let split = TlsRecordSplitProfile::new(1).expect("profile");
    assert!(CompositeProfile::new(Some(fake), Some(split)).is_ok());
}

#[test]
fn randomize_split_requires_the_sni_position() {
    assert_eq!(
        TlsRecordSplitProfile::with_positions(vec![TlsSplitPosition::MID_SLD])
            .expect("positions")
            .with_randomize(true),
        Err(ProfileError::RandomizeWithoutSni)
    );
    assert_eq!(
        TlsRecordSplitProfile::new(1)
            .expect("numeric split")
            .with_randomize(true),
        Err(ProfileError::RandomizeWithoutSni)
    );
    let profile = TlsRecordSplitProfile::with_positions(vec![
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
    ])
    .expect("positions")
    .with_randomize(true)
    .expect("randomize is allowed");
    assert!(profile.randomize());
}

#[test]
fn randomized_sni_split_is_stable_and_stays_inside_the_host_name() {
    let profile = TlsRecordSplitProfile::with_positions(vec![
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
    ])
    .expect("positions")
    .with_randomize(true)
    .expect("randomize is allowed");

    let mut distinct = std::collections::BTreeSet::new();
    for seed in 0u8..8 {
        let payload = client_hello_with_session_id("discord.com", &[seed; 4]);
        let info = client_hello_info(&payload).expect("hello info");
        let boundaries = profile.boundaries(&payload).expect("boundaries");
        assert_eq!(boundaries.len(), 2);
        assert!(boundaries[0] >= info.host_name_offset);
        assert!(
            boundaries[0] < boundaries[1],
            "the point stays inside the name"
        );
        distinct.insert(boundaries[0]);
    }
    assert!(
        distinct.len() > 1,
        "different ClientHellos must vary the split point"
    );

    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr();
    let strategy = Strategy::new(
        StrategyId::new("randomized"),
        StrategyProfile::TlsRecordSplit(profile.clone()),
    );
    let first = strategy.apply(&PacketView::parse(&bytes, &addr).expect("packet"));
    let second = strategy.apply(&PacketView::parse(&bytes, &addr).expect("packet"));
    assert_eq!(first, second, "the same hello keeps the same plan");
    let boundaries = profile.boundaries(&payload).expect("boundaries");
    assert_eq!(first.outputs.len(), boundaries.len() + 1);
    let mut offsets: Vec<usize> = first
        .outputs
        .iter()
        .map(|output| usize::try_from(seq_of(&output.bytes).wrapping_sub(SEQ)).expect("offset"))
        .collect();
    offsets.sort_unstable();
    assert_eq!(
        &offsets[1..],
        boundaries.as_slice(),
        "apply and boundaries must agree on the randomized split"
    );
}

#[test]
fn randomized_split_falls_back_for_a_single_character_sld() {
    let profile = TlsRecordSplitProfile::with_positions(vec![
        TlsSplitPosition::SNI,
        TlsSplitPosition::MID_SLD,
    ])
    .expect("positions")
    .with_randomize(true)
    .expect("randomize is allowed");
    let payload = client_hello("x.com");
    let info = client_hello_info(&payload).expect("hello info");
    let boundaries = profile.boundaries(&payload).expect("boundaries");
    assert_eq!(
        boundaries[0], info.host_name_offset,
        "the span is empty for a one-character SLD"
    );
}

#[test]
fn semantic_split_offsets_shift_named_boundaries() {
    // The fixture places "discord.com" at payload offset 61: the SLD label
    // "discord" starts at 61 and is seven bytes long, so midsld is 64 and
    // endhost is 72.
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let cases = [
        ("sld", 61_usize),
        ("sld+3", 64),
        ("midsld-1", 63),
        ("midsld+2", 66),
        ("endhost-1", 71),
        ("endhost-0", 72),
    ];
    for (name, expected) in cases {
        let position = TlsSplitPosition::from_name(name).expect("position name");
        let strategy = tls_record_split_positions(vec![position]);
        assert_eq!(
            split_boundaries(&strategy, &bytes),
            vec![expected],
            "{name} must resolve to {expected}"
        );
    }
}

#[test]
fn unknown_or_out_of_range_split_offsets_are_rejected() {
    for name in [
        "",
        "sni+",
        "sni-",
        "sni+1+1",
        "midsld+65",
        "midsld-65",
        "sld+100",
        "foo+1",
        "sni+1x",
        "SLD",
        "sld 3",
    ] {
        assert!(
            TlsSplitPosition::from_name(name).is_none(),
            "{name:?} must be rejected"
        );
    }
}

#[test]
fn ip_id_zero_clears_only_the_fake_identification() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let mut options = fake_options("decoy.example");
    options.ip_id_zero = true;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    assert_eq!(plan.fake_packets.len(), 1);
    let fake = &plan.fake_packets[0].bytes;
    assert_eq!(&fake[4..6], &[0, 0], "fake IP ID must be zero");
    assert_valid_checksums(fake);
    assert_eq!(
        &plan.outputs[0].bytes[4..6],
        &0x1234_u16.to_be_bytes(),
        "the real segment keeps its identification"
    );
}

#[test]
fn ip_id_is_kept_by_default() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let plan = fake_tls("decoy.example", FakeTlsProfile::DEFAULT_TTL)
        .apply_bytes(&bytes, &outbound_addr());

    assert_eq!(
        &plan.fake_packets[0].bytes[4..6],
        &0x1234_u16.to_be_bytes(),
        "without opt-in the fake copies the original identification"
    );
}

#[test]
fn badsum_corrupts_only_the_fake_tcp_checksum() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let mut options = fake_options("decoy.example");
    options.badsum = true;
    let plan = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    let fake = &plan.fake_packets[0].bytes;
    let expected_ip = ipv4_header_checksum(fake).expect("ipv4 header");
    assert_eq!(
        &fake[10..12],
        &expected_ip.to_be_bytes(),
        "the IP checksum must stay valid so the packet is routed"
    );

    let expected_tcp = tcp_checksum(fake).expect("tcp segment");
    let header_len = usize::from(
        PacketView::parse(fake, &outbound_addr())
            .expect("fake parses")
            .ipv4()
            .expect("IPv4")
            .header_len,
    );
    assert_ne!(
        &fake[header_len + 16..header_len + 18],
        &expected_tcp.to_be_bytes(),
        "the TCP checksum must be wrong"
    );
    assert_eq!(
        &plan.outputs[0].bytes[..],
        &bytes[..],
        "the real segment is untouched"
    );
    assert!(
        plan.fake_packets[0].address.preserve_tcp_checksum,
        "the corruption only survives the wire when the send directive is set"
    );
    assert!(
        !plan.outputs[0].address.preserve_tcp_checksum,
        "the real segment must let WinDivert recalculate its checksum"
    );
}

#[test]
fn only_a_badsum_fake_carries_the_checksum_directive() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);

    let plain =
        fake_tls_with_options(fake_options("decoy.example")).apply_bytes(&bytes, &outbound_addr());
    assert!(
        !plain.fake_packets[0].address.preserve_tcp_checksum,
        "a valid fake checksum must not be preserved"
    );

    let mut options = fake_options("decoy.example");
    options.badsum = true;
    let bad = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());
    assert!(bad.fake_packets[0].address.preserve_tcp_checksum);
    assert!(!bad.outputs[0].address.preserve_tcp_checksum);
}

#[test]
fn badsum_uses_the_ipv4_header_length_with_options() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &IP_NOP_OPTIONS, &[]);

    let good =
        fake_tls_with_options(fake_options("decoy.example")).apply_bytes(&bytes, &outbound_addr());
    let mut options = fake_options("decoy.example");
    options.badsum = true;
    let bad = fake_tls_with_options(options).apply_bytes(&bytes, &outbound_addr());

    let good_bytes = &good.fake_packets[0].bytes;
    let bad_bytes = &bad.fake_packets[0].bytes;
    let header_len = usize::from(
        PacketView::parse(bad_bytes, &outbound_addr())
            .expect("fake parses")
            .ipv4()
            .expect("IPv4")
            .header_len,
    );
    assert_eq!(header_len, 24, "the fixture carries IPv4 options");
    assert_eq!(good_bytes.len(), bad_bytes.len());

    // XOR 0xff only touches the high byte of the TCP checksum: exactly one byte
    // differs, and it sits right after the IPv4 options.
    let changed: Vec<usize> = (0..good_bytes.len())
        .filter(|index| good_bytes[*index] != bad_bytes[*index])
        .collect();
    assert_eq!(changed, vec![header_len + 16]);
}

#[test]
fn fake_tls_rejects_invalid_auto_ttl_parameters() {
    let invalid_cases = [
        AutoTtl {
            delta: 0,
            min: 2,
            max: 12,
        },
        AutoTtl {
            delta: 17,
            min: 2,
            max: 12,
        },
        AutoTtl {
            delta: 2,
            min: 0,
            max: 12,
        },
        AutoTtl {
            delta: 2,
            min: 17,
            max: 20,
        },
        AutoTtl {
            delta: 2,
            min: 6,
            max: 5,
        },
        AutoTtl {
            delta: 2,
            min: 2,
            max: 33,
        },
    ];

    for cfg in invalid_cases {
        let mut options = fake_options("decoy.example");
        options.auto_ttl = Some(cfg);
        assert_eq!(
            FakeTlsProfile::with_options(options),
            Err(ProfileError::InvalidAutoTtl),
            "invalid auto_ttl {cfg:?} must be rejected"
        );
    }

    let mut min_valid = fake_options("decoy.example");
    min_valid.auto_ttl = Some(AutoTtl {
        delta: 1,
        min: 1,
        max: 1,
    });
    assert!(FakeTlsProfile::with_options(min_valid).is_ok());

    let mut max_valid = fake_options("decoy.example");
    max_valid.auto_ttl = Some(AutoTtl {
        delta: FakeTlsProfile::MAX_AUTO_TTL_DELTA,
        min: 16,
        max: FakeTlsProfile::MAX_AUTO_TTL,
    });
    let profile = FakeTlsProfile::with_options(max_valid).expect("upper bounds are valid");
    assert_eq!(
        profile.auto_ttl(),
        Some(AutoTtl {
            delta: 16,
            min: 16,
            max: 32,
        })
    );
}

#[test]
fn apply_with_context_sets_resolved_ttl_on_fake_packets() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr();
    let packet = PacketView::parse(&bytes, &addr).expect("packet parses");

    let mut options = fake_options("decoy.example");
    options.ttl = 3;
    options.repeats = 2;
    options.auto_ttl = Some(AutoTtl {
        delta: 2,
        min: 2,
        max: 12,
    });
    let strategy = fake_tls_with_options(options);

    let cases = [(None, 3_u8), (Some(1), 3_u8), (Some(14), 12_u8)];
    for (server_hops, expected_ttl) in cases {
        let plan = strategy.apply_with_context(
            &packet,
            ApplyContext {
                server_hops,
                injector_hops: None,
            },
        );
        assert_eq!(plan.fake_packets.len(), 2);
        for fake in &plan.fake_packets {
            let parsed = PacketView::parse(&fake.bytes, &addr).expect("fake parses");
            assert_eq!(parsed.ttl(), expected_ttl);
            assert_eq!(fake.bytes[8], expected_ttl);
            assert_valid_checksums(&fake.bytes);
        }
    }

    let mut clamped_options = fake_options("decoy.example");
    clamped_options.ttl = 3;
    clamped_options.auto_ttl = Some(AutoTtl {
        delta: 2,
        min: 5,
        max: 12,
    });
    let clamped_plan = fake_tls_with_options(clamped_options).apply_with_context(
        &packet,
        ApplyContext {
            server_hops: Some(2),
            injector_hops: None,
        },
    );
    assert_eq!(clamped_plan.fake_packets[0].bytes[8], 1);

    let mut high_options = fake_options("decoy.example");
    high_options.ttl = 3;
    high_options.auto_ttl = Some(AutoTtl {
        delta: 2,
        min: 2,
        max: 32,
    });
    let high_plan = fake_tls_with_options(high_options).apply_with_context(
        &packet,
        ApplyContext {
            server_hops: Some(40),
            injector_hops: None,
        },
    );
    assert_eq!(high_plan.fake_packets[0].bytes[8], 32);
}

#[test]
fn composite_apply_with_context_sets_resolved_ttl_on_fake_packets() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr();
    let packet = PacketView::parse(&bytes, &addr).expect("packet parses");

    let mut options = fake_options("decoy.example");
    options.ttl = 3;
    options.repeats = 2;
    options.auto_ttl = Some(AutoTtl {
        delta: 2,
        min: 2,
        max: 32,
    });
    let fake_profile = FakeTlsProfile::with_options(options).expect("valid fake profile");
    let split_profile = TlsRecordSplitProfile::new(1).expect("valid split profile");

    for composite in [
        composite_strategy(Some(fake_profile.clone()), None),
        composite_strategy(Some(fake_profile), Some(split_profile)),
    ] {
        let fallback = composite.apply_with_context(&packet, ApplyContext::default());
        assert_eq!(fallback.fake_packets.len(), 2);
        for fake in &fallback.fake_packets {
            assert_eq!(fake.bytes[8], 3);
            assert_valid_checksums(&fake.bytes);
        }

        let resolved = composite.apply_with_context(
            &packet,
            ApplyContext {
                server_hops: Some(40),
                injector_hops: Some(6),
            },
        );
        assert_eq!(resolved.fake_packets.len(), 2);
        for fake in &resolved.fake_packets {
            let parsed = PacketView::parse(&fake.bytes, &addr).expect("fake parses");
            assert_eq!(parsed.ttl(), 32);
            assert_eq!(fake.bytes[8], 32);
            assert_valid_checksums(&fake.bytes);
        }
    }
}

fn udp_packet_of_len(payload_len: usize) -> Vec<u8> {
    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    udp_packet(&payload)
}

#[test]
fn fake_tls_tcp_ts_offset_shifts_tsval_and_fails_open_when_missing() {
    let payload = client_hello("discord.com");
    let with_ts = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &TCP_TIMESTAMP_OPTIONS);
    let addr = outbound_addr();
    let view = PacketView::parse(&with_ts, &addr).expect("packet parses");

    let mut opts = fake_options("decoy.example");
    opts.tcp_ts_offset = -5;
    let plan = fake_tls_with_options(opts.clone()).apply(&view);
    assert_eq!(plan.fake_packets.len(), 1);
    let fake_bytes = &plan.fake_packets[0].bytes;
    let fake_view = PacketView::parse(fake_bytes, &addr).expect("fake parses");
    let fake_tcp = fake_view.tcp().expect("tcp");
    let ip_len = fake_view.ip_header_len();
    let fake_opts = &fake_bytes[ip_len + 20..ip_len + usize::from(fake_tcp.header.header_len)];
    let ts = tcp_timestamp_option(fake_opts).expect("timestamp preserved");
    assert_eq!(ts.ts_val, 1u32.wrapping_add_signed(-5));
    assert_eq!(ts.ts_ecr, 2);
    assert_valid_checksums(fake_bytes);

    // Without timestamp option -> fail-open Direct.
    let without_ts = tcp_packet(&payload);
    let view_no_ts = PacketView::parse(&without_ts, &addr).expect("packet parses");
    let fail_open = fake_tls_with_options(opts.clone()).apply(&view_no_ts);
    assert!(fail_open.is_fail_open());

    // Combined with tcp_ts_up and tcp_md5.
    let mut combo = opts.clone();
    combo.tcp_ts_up = true;
    combo.tcp_md5 = true;
    let combo_plan = fake_tls_with_options(combo).apply(&view);
    assert_eq!(combo_plan.fake_packets.len(), 1);
    let combo_bytes = &combo_plan.fake_packets[0].bytes;
    let combo_view = PacketView::parse(combo_bytes, &addr).expect("combo fake parses");
    let combo_tcp = combo_view.tcp().expect("tcp");
    let combo_ip_len = combo_view.ip_header_len();
    let combo_opts =
        &combo_bytes[combo_ip_len + 20..combo_ip_len + usize::from(combo_tcp.header.header_len)];
    assert_eq!(combo_opts[0], 8, "tcp_ts_up moves timestamp first");
    let combo_ts = tcp_timestamp_option(combo_opts).expect("timestamp preserved");
    assert_eq!(combo_ts.ts_val, 1u32.wrapping_add_signed(-5));
    assert_eq!(combo_ts.ts_ecr, 2);
    assert!(
        combo_opts.windows(2).any(|w| w == [19, 18]),
        "tcp_md5 option appended"
    );
    assert_valid_checksums(combo_bytes);

    // Malformed TCP options -> fail-open Direct.
    let malformed_opts: [u8; 4] = [0x08, 0x05, 0x00, 0x00];
    let with_bad_opts = tcp_packet_with_options(&payload, SEQ, TCP_PSH_ACK, &[], &malformed_opts);
    let view_bad_opts = PacketView::parse(&with_bad_opts, &addr).expect("packet parses");
    let bad_opts_plan = fake_tls_with_options(opts).apply(&view_bad_opts);
    assert!(bad_opts_plan.is_fail_open());
}

#[test]
fn fake_tls_tcp_seq_offset_and_conflict() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr();
    let view = PacketView::parse(&bytes, &addr).expect("packet parses");

    for delta in [-100i32, 100i32] {
        let mut opts = fake_options("decoy.example");
        opts.tcp_seq_offset = Some(delta);
        let plan = fake_tls_with_options(opts).apply(&view);
        assert_eq!(plan.fake_packets.len(), 1);
        let fake_view = PacketView::parse(&plan.fake_packets[0].bytes, &addr).expect("fake parses");
        assert_eq!(
            fake_view.tcp().expect("tcp").header.seq,
            SEQ.wrapping_add_signed(delta)
        );
        assert_valid_checksums(&plan.fake_packets[0].bytes);
    }

    let mut conflict = fake_options("decoy.example");
    conflict.seq_offset = 10;
    conflict.tcp_seq_offset = Some(-10);
    assert_eq!(
        FakeTlsProfile::with_options(conflict),
        Err(ProfileError::SeqOffsetConflict)
    );
}

#[test]
fn fake_tls_tcp_flags_unset_ack_clears_ack_and_skips_ack_offset() {
    let payload = client_hello("discord.com");
    let bytes = tcp_packet(&payload);
    let addr = outbound_addr();
    let view = PacketView::parse(&bytes, &addr).expect("packet parses");

    let mut opts = fake_options("decoy.example");
    opts.tcp_flags_unset_ack = true;
    opts.ack_offset = -123;
    let plan = fake_tls_with_options(opts).apply(&view);
    assert_eq!(plan.fake_packets.len(), 1);
    let fake_view = PacketView::parse(&plan.fake_packets[0].bytes, &addr).expect("fake parses");
    let tcp = fake_view.tcp().expect("tcp");
    assert_eq!(tcp.header.flags & TCP_FLAG_ACK, 0);
    assert_eq!(tcp.header.ack, ACK);
    assert_valid_checksums(&plan.fake_packets[0].bytes);
}

#[test]
fn ipfrag_profile_validation_tcp_udp_disorder_and_mss_passthrough() {
    assert_eq!(
        IpFragProfile::new(None, None, false),
        Err(ProfileError::InvalidIpFrag)
    );
    assert_eq!(
        IpFragProfile::new(Some(16), None, false),
        Err(ProfileError::InvalidIpFrag)
    );
    assert_eq!(
        IpFragProfile::new(None, Some(12), false),
        Err(ProfileError::InvalidIpFrag)
    );

    let addr = outbound_addr();

    // TCP pos_tcp = 32
    let tcp_bytes = tcp_packet(&client_hello("discord.com"));
    let tcp_view = PacketView::parse(&tcp_bytes, &addr).expect("tcp parses");
    let tcp_profile =
        IpFragProfile::new(Some(IpFragProfile::DEFAULT_POS_TCP), None, false).expect("valid");
    let tcp_strategy = Strategy::new(
        StrategyId::new("ipfrag_tcp"),
        StrategyProfile::IpFrag(tcp_profile),
    );
    assert_eq!(tcp_strategy.chain(), vec!["ipfrag"]);
    let tcp_plan = tcp_strategy.apply(&tcp_view);
    assert_eq!(tcp_plan.outputs.len(), 2);
    assert!(tcp_plan
        .outputs
        .iter()
        .all(|o| o.kind == OutPacketKind::Rewritten));
    assert_eq!(tcp_plan.outputs[0].bytes.len(), 20 + 32);
    assert_eq!(
        u16::from_be_bytes([tcp_plan.outputs[0].bytes[6], tcp_plan.outputs[0].bytes[7]]),
        0x2000
    );
    assert_eq!(
        u16::from_be_bytes([tcp_plan.outputs[1].bytes[6], tcp_plan.outputs[1].bytes[7]]),
        32 / 8
    );

    // mss::limit_plan passes valid IPv4 fragments through unchanged
    let limited = mss::limit_plan(tcp_plan.clone(), 1_460).expect("mss passthrough");
    assert_eq!(limited.outputs, tcp_plan.outputs);

    // mss::limit_plan rejects an oversized fragment (total_len > 20 + 20 + mss)
    let first_len = tcp_plan.outputs[0].bytes.len(); // 52 bytes
    assert!(mss::limit_plan(tcp_plan.clone(), first_len - 41).is_none());

    // Fail-open on non-ClientHello / non-HTTP TCP payload
    let opaque_tcp = tcp_packet(&[0xab; 80]);
    let opaque_view = PacketView::parse(&opaque_tcp, &addr).expect("opaque parses");
    assert!(tcp_strategy.apply(&opaque_view).is_fail_open());

    // HTTP request head is accepted
    let http_tcp = tcp_packet(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let http_view = PacketView::parse(&http_tcp, &addr).expect("http parses");
    assert_eq!(tcp_strategy.apply(&http_view).outputs.len(), 2);

    // Fail-open on SYN, RST, and small payload
    for flags in [TCP_FLAG_SYN, TCP_FLAG_RST] {
        let mut ctrl = tcp_packet(&[]);
        ctrl[33] = flags;
        fix_tcp_checksum(&mut ctrl).expect("ck");
        let view = PacketView::parse(&ctrl, &addr).expect("ctrl parses");
        assert!(tcp_strategy.apply(&view).is_fail_open());
    }
    let small = tcp_packet(&[0u8; 8]); // transport len 28 <= pos_tcp 32
    let small_view = PacketView::parse(&small, &addr).expect("small parses");
    assert!(tcp_strategy.apply(&small_view).is_fail_open());

    // UDP pos_udp = 8 and 16 with disorder
    let udp_bytes = udp_packet_of_len(120);
    let udp_view = PacketView::parse(&udp_bytes, &addr).expect("udp parses");
    for pos in [IpFragProfile::UDP_POS_8, IpFragProfile::UDP_POS_16] {
        let ordered = IpFragProfile::new(None, Some(pos), false)
            .expect("valid")
            .apply(&udp_view);
        let disordered = IpFragProfile::new(None, Some(pos), true)
            .expect("valid")
            .apply(&udp_view);
        assert_eq!(ordered.outputs.len(), 2);
        assert_eq!(disordered.outputs.len(), 2);
        assert_eq!(disordered.outputs[0].bytes, ordered.outputs[1].bytes);
        assert_eq!(disordered.outputs[1].bytes, ordered.outputs[0].bytes);
    }
}

#[test]
fn udplen_profile_and_quic_fake_helpers() {
    assert_eq!(UdpLenProfile::new(1), Err(ProfileError::InvalidUdpLen));
    assert_eq!(UdpLenProfile::new(65), Err(ProfileError::InvalidUdpLen));
    assert_eq!(
        UdpLenProfile::with_max_mtu(8, 500),
        Err(ProfileError::InvalidUdpLen)
    );

    let addr = outbound_addr();
    let udp_bytes = udp_packet_of_len(100);
    let udp_view = PacketView::parse(&udp_bytes, &addr).expect("udp parses");
    let profile = UdpLenProfile::new(16).expect("valid");
    let strategy = Strategy::new(StrategyId::new("udplen"), StrategyProfile::UdpLen(profile));
    assert_eq!(strategy.chain(), vec!["udplen"]);
    let plan = strategy.apply(&udp_view);
    assert_eq!(plan.outputs.len(), 1);
    assert_eq!(plan.outputs[0].kind, OutPacketKind::Rewritten);
    assert_eq!(plan.outputs[0].bytes.len(), udp_bytes.len() + 16);

    // MTU exceed -> fail-open
    let tight = UdpLenProfile::with_max_mtu(16, 576).expect("valid");
    let large_udp = udp_packet_of_len(548); // total = 576
    let large_view = PacketView::parse(&large_udp, &addr).expect("parses");
    assert!(tight.apply(&large_view).is_fail_open());

    // quic_fake helpers
    let helper_pad = quic_fake::apply_udp_padding(&udp_view, &profile);
    assert_eq!(helper_pad, plan);

    // Negative: non-QUIC UDP on port 443 fails open
    assert!(quic_fake::fragment_quic_initial(&udp_view, 8, true).is_fail_open());

    // Build a real QUIC v1 Initial datagram via quic_fake::fake_initial
    let quic_profile =
        quic_fake::QuicFakeProfile::new(DomainName::parse("decoy.example").expect("domain"), 3, 1)
            .expect("valid quic profile");
    let quic_bytes = quic_fake::fake_initial(&udp_view, &quic_profile)
        .into_iter()
        .next()
        .expect("fake QUIC Initial built")
        .bytes;
    let quic_view = PacketView::parse(&quic_bytes, &addr).expect("quic packet parses");
    let helper_frag = quic_fake::fragment_quic_initial(&quic_view, 8, true);
    assert_eq!(helper_frag.outputs.len(), 2);
    assert_eq!(
        u16::from_be_bytes([
            helper_frag.outputs[0].bytes[6],
            helper_frag.outputs[0].bytes[7]
        ]),
        2
    );

    // Negative: non-443 UDP carrying a QUIC Initial payload fails open
    let mut non_443 = quic_bytes.clone();
    non_443[22..24].copy_from_slice(&8443u16.to_be_bytes());
    let non_443_view = PacketView::parse(&non_443, &addr).expect("non-443 parses");
    assert!(quic_fake::fragment_quic_initial(&non_443_view, 8, true).is_fail_open());
}
