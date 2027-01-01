//! Behaviour tests for the IPv4/TCP/UDP parser and checksum repair.
//!
//! Every packet below is a synthetic literal built from documentation
//! addresses (RFC 5737 TEST-NET ranges). No captured user traffic is stored in
//! this repository.

use std::net::{IpAddr, Ipv4Addr};

use adpi_model::{FlowKey, PacketAddr, PacketDirection, PacketRecord, Protocol};
use adpi_packet::{
    checksum16, extract_tcp_payload, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum,
    sum16, tcp_checksum, PacketView, ParseError, TransportView,
};

/// TCP SYN: 192.0.2.10:51515 -> 93.184.216.34:443, TTL 64, no payload.
const TCP_SYN: [u8; 40] = [
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x30, 0xb7, 0xc0, 0x00, 0x02, 0x0a,
    0x5d, 0xb8, 0xd8, 0x22, 0xc9, 0x3b, 0x01, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0xfa, 0xf0, 0xad, 0xaf, 0x00, 0x00,
];

/// TCP PSH|ACK carrying "hello": 192.0.2.10:40000 -> 203.0.113.80:80.
const TCP_PAYLOAD: [u8; 45] = [
    0x45, 0x00, 0x00, 0x2d, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x3c, 0x6f, 0xc0, 0x00, 0x02, 0x0a,
    0xcb, 0x00, 0x71, 0x50, 0x9c, 0x40, 0x00, 0x50, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x01,
    0x50, 0x18, 0x20, 0x00, 0x39, 0x6f, 0x00, 0x00, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
];

/// UDP: 192.0.2.10:53000 -> 203.0.113.53:53, eight payload bytes.
const UDP_DNS: [u8; 36] = [
    0x45, 0x00, 0x00, 0x24, 0x00, 0x02, 0x40, 0x00, 0x40, 0x11, 0x3c, 0x87, 0xc0, 0x00, 0x02, 0x0a,
    0xcb, 0x00, 0x71, 0x35, 0xcf, 0x08, 0x00, 0x35, 0x00, 0x10, 0x22, 0x3c, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08,
];

/// TCP ACK with four IP option bytes (IHL 6) and four TCP option bytes.
const TCP_OPTIONS: [u8; 48] = [
    0x46, 0x00, 0x00, 0x30, 0xab, 0xcd, 0x40, 0x00, 0x40, 0x06, 0x94, 0x14, 0xc0, 0x00, 0x02, 0x0a,
    0x5d, 0xb8, 0xd8, 0x22, 0x01, 0x01, 0x01, 0x00, 0xc9, 0x3b, 0x01, 0xbb, 0x55, 0x66, 0x77, 0x88,
    0x00, 0x00, 0x00, 0x00, 0x60, 0x10, 0x10, 0x00, 0xfe, 0x04, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00,
];

/// TCP PSH|ACK carrying "hi": four IP option bytes (IHL 6) but a minimal
/// 20-byte TCP header (data offset 5), so the IP header is 24 bytes while the
/// TCP header is 20 and the two lengths cannot be confused.
const TCP_IP_OPTIONS_ONLY: [u8; 46] = [
    0x46, 0x00, 0x00, 0x2e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x27, 0x3a, 0xc0, 0x00, 0x02, 0x0a,
    0xcb, 0x00, 0x71, 0x50, 0x01, 0x01, 0x01, 0x00, 0x9c, 0x40, 0x00, 0x50, 0xaa, 0xbb, 0xcc, 0xdd,
    0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x20, 0x00, 0x14, 0xdb, 0x00, 0x00, 0x68, 0x69,
];

/// IPv6 TCP SYN. The MVP is IPv4-only, so this must be refused unparsed.
const IPV6_TCP: [u8; 40] = [
    0x60, 0x00, 0x00, 0x00, 0x00, 0x14, 0x06, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x14, 0x50, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// ICMP echo: 192.0.2.10 -> 203.0.113.53.
const ICMP_ECHO: [u8; 28] = [
    0x45, 0x00, 0x00, 0x1c, 0x00, 0x03, 0x40, 0x00, 0x40, 0x01, 0x3c, 0x9e, 0xc0, 0x00, 0x02, 0x0a,
    0xcb, 0x00, 0x71, 0x35, 0x08, 0x00, 0xf7, 0xfd, 0x00, 0x01, 0x00, 0x01,
];

/// TCP SYN with the more-fragments flag set. Fragments are never parsed.
const TCP_FRAGMENT: [u8; 40] = [
    0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x20, 0x00, 0x40, 0x06, 0x50, 0xb7, 0xc0, 0x00, 0x02, 0x0a,
    0x5d, 0xb8, 0xd8, 0x22, 0xc9, 0x3b, 0x01, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0xfa, 0xf0, 0xad, 0xaf, 0x00, 0x00,
];

const SRC_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const DST_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

/// Independent RFC 1071 reference used to verify the production checksums.
fn ones_sum(data: &[u8]) -> u16 {
    let mut acc: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        acc += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [tail] = remainder {
        acc += u32::from(*tail) << 8;
    }
    while acc > u32::from(u16::MAX) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn ipv4_checksum_valid(packet: &[u8]) -> bool {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    ones_sum(&packet[..header_len]) == u16::MAX
}

fn pseudo_header_and_segment(packet: &[u8]) -> Vec<u8> {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let segment = &packet[header_len..total_len];

    let mut buffer = Vec::with_capacity(12 + segment.len());
    buffer.extend_from_slice(&packet[12..20]);
    buffer.push(0);
    buffer.push(packet[9]);
    buffer.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buffer.extend_from_slice(segment);
    buffer
}

fn tcp_checksum_valid(packet: &[u8]) -> bool {
    ones_sum(&pseudo_header_and_segment(packet)) == u16::MAX
}

fn patched(packet: &[u8], offset: usize, value: u8) -> Vec<u8> {
    let mut copy = packet.to_vec();
    copy[offset] = value;
    copy
}

fn parse(bytes: &[u8]) -> Result<PacketView<'_>, ParseError> {
    PacketView::parse(bytes, &PacketAddr::outbound())
}

fn parse_error(bytes: &[u8]) -> Option<ParseError> {
    parse(bytes).err()
}

/// Builds a TCP SYN from the fixed endpoints with the given TCP option area.
fn syn_with_tcp_options(options: &[u8]) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0, "TCP options are 32-bit aligned");
    let tcp_header_len = 20 + options.len();
    let total_len = 20 + tcp_header_len;
    let mut packet = vec![0_u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(
        &u16::try_from(total_len)
            .expect("test packet fits")
            .to_be_bytes(),
    );
    packet[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&SRC_IP.octets());
    packet[16..20].copy_from_slice(&DST_IP.octets());
    packet[20..22].copy_from_slice(&51_515_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
    packet[24..28].copy_from_slice(&0x1122_3344_u32.to_be_bytes());
    packet[32] = u8::try_from(tcp_header_len / 4).expect("TCP data offset fits") << 4;
    packet[33] = 0x02;
    packet[34..36].copy_from_slice(&0xffff_u16.to_be_bytes());
    packet[40..].copy_from_slice(options);
    fix_ipv4_checksum(&mut packet).expect("IPv4 checksum");
    fix_tcp_checksum(&mut packet).expect("TCP checksum");
    packet
}

#[test]
fn syn_mss_option_is_exposed() {
    let packet = syn_with_tcp_options(&[2, 4, 0x05, 0xb4]);
    assert_eq!(parse(&packet).expect("SYN parses").tcp_mss(), Some(1460));

    let padded = syn_with_tcp_options(&[1, 1, 2, 4, 0x00, 0x64, 1, 1]);
    assert_eq!(
        parse(&padded).expect("padded SYN parses").tcp_mss(),
        Some(100)
    );
}

#[test]
fn only_syn_segments_report_an_mss() {
    assert_eq!(
        parse(&TCP_OPTIONS)
            .expect("options packet parses")
            .tcp_mss(),
        None,
        "an ACK must not be read as a SYN-ACK"
    );
    assert_eq!(
        parse(&TCP_SYN).expect("SYN parses").tcp_mss(),
        None,
        "a SYN without options has no MSS"
    );
}

#[test]
fn a_malformed_mss_option_area_returns_none() {
    let packet = syn_with_tcp_options(&[2, 3, 0, 0]);
    assert_eq!(
        parse(&packet).expect("packet parses").tcp_mss(),
        None,
        "MSS with a length other than four is not trusted"
    );
}

#[test]
fn minimal_tcp_syn_is_parsed() {
    let view = parse(&TCP_SYN).expect("a well-formed IPv4/TCP packet parses");

    assert_eq!(view.len(), 40);
    assert_eq!(view.bytes(), &TCP_SYN);
    assert!(view.is_tcp());
    assert!(view.udp().is_none());
    assert!(matches!(view.transport(), TransportView::Tcp(_)));

    let ipv4 = view.ipv4().expect("IPv4 header");
    assert_eq!(ipv4.header_len, 20);
    assert_eq!(ipv4.total_len, 40);
    assert_eq!(ipv4.ttl, 64);
    assert_eq!(ipv4.protocol, 6);
    assert_eq!(ipv4.identification, 0x1234);
    assert_eq!(ipv4.flags_fragment, 0x4000);
    assert_eq!(ipv4.src, SRC_IP);
    assert_eq!(ipv4.dst, DST_IP);
}

#[test]
fn packet_addr_metadata_is_preserved() {
    let addr = PacketAddr::inbound()
        .with_loopback(true)
        .with_impostor(true)
        .with_if_idx(17)
        .with_sub_if_idx(3)
        .with_timestamp(1_700_000_000_123)
        .with_ip_checksum(true)
        .with_tcp_checksum(true)
        .with_udp_checksum(true);
    let view = PacketView::parse(&TCP_SYN, &addr).expect("well-formed packet parses");

    assert_eq!(view.addr(), &addr);
    assert_eq!(view.addr().direction, PacketDirection::Inbound);
    assert!(view.addr().loopback);
    assert!(view.addr().impostor);
    assert_eq!(view.addr().if_idx, 17);
    assert_eq!(view.addr().sub_if_idx, 3);
    assert_eq!(view.addr().timestamp, 1_700_000_000_123);
    assert!(view.addr().ip_checksum);
    assert!(view.addr().tcp_checksum);
    assert!(view.addr().udp_checksum);
    assert!(!view.addr().ipv6);
}

#[test]
fn tcp_segment_exposes_sequence_flags_and_payload() {
    let view = parse(&TCP_PAYLOAD).expect("well-formed IPv4/TCP packet parses");
    let tcp = view.tcp().expect("packet carries a TCP segment");

    assert_eq!(tcp.header.src_port, 40000);
    assert_eq!(tcp.header.dst_port, 80);
    assert_eq!(tcp.header.seq, 0xaabb_ccdd);
    assert_eq!(tcp.header.ack, 1);
    assert_eq!(tcp.header.header_len, 20);
    assert_eq!(tcp.header.flags, 0x18);
    assert!(tcp.header.is_psh());
    assert!(tcp.header.is_ack());
    assert!(!tcp.header.is_syn());
    assert!(!tcp.header.is_fin());
    assert!(!tcp.header.is_rst());
    assert!(!tcp.header.is_urg());

    assert_eq!(view.tcp_payload(), Some(&b"hello"[..]));
    assert_eq!(view.payload(), b"hello");
    assert_eq!(view.len(), 45);
}

#[test]
fn tcp_syn_flags_are_reported() {
    let view = parse(&TCP_SYN).expect("well-formed IPv4/TCP packet parses");
    let tcp = view.tcp().expect("packet carries a TCP segment");

    assert_eq!(tcp.header.src_port, 51515);
    assert_eq!(tcp.header.dst_port, 443);
    assert_eq!(tcp.header.seq, 0x1122_3344);
    assert_eq!(tcp.header.ack, 0);
    assert_eq!(tcp.header.flags, 0x02);
    assert!(tcp.header.is_syn());
    assert!(!tcp.header.is_ack());
    assert_eq!(view.tcp_payload(), Some(&b""[..]));
}

#[test]
fn header_offsets_respect_ip_and_tcp_options() {
    let view = parse(&TCP_OPTIONS).expect("packet with options parses");

    assert_eq!(view.ipv4().expect("IPv4 header").header_len, 24);
    let tcp = view.tcp().expect("packet carries a TCP segment");
    assert_eq!(tcp.header.header_len, 24);
    assert_eq!(tcp.header.dst_port, 443);
    assert_eq!(tcp.header.flags, 0x10);
    assert_eq!(tcp.payload, b"");
    assert_eq!(view.len(), 48);
}

#[test]
fn udp_is_parsed_for_exclusion_only() {
    let view = parse(&UDP_DNS).expect("well-formed IPv4/UDP packet parses");

    assert!(view.tcp().is_none());
    assert!(!view.is_tcp());
    assert_eq!(view.tcp_payload(), None);

    let udp = view.udp().expect("packet carries a UDP datagram");
    assert_eq!(udp.header.src_port, 53000);
    assert_eq!(udp.header.dst_port, 53);
    assert_eq!(udp.header.len, 16);
    assert_eq!(udp.payload, &[1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn flow_key_matches_the_five_tuple() {
    let tcp = parse(&TCP_SYN).expect("packet parses").flow_key();
    let expected = FlowKey::new(
        IpAddr::V4(SRC_IP),
        IpAddr::V4(DST_IP),
        51515,
        443,
        Protocol::Tcp,
    );
    assert_eq!(tcp, expected);
    assert_eq!(tcp.reversed(), expected.reversed());

    let udp = parse(&UDP_DNS).expect("packet parses").flow_key();
    assert_eq!(udp.protocol, Protocol::Udp);
    assert_eq!(udp.src_port, 53000);
    assert_eq!(udp.dst_port, 53);
}

#[test]
fn trailing_bytes_after_total_length_are_ignored() {
    let mut packet = TCP_SYN.to_vec();
    packet.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let view = parse(&packet).expect("padded packet parses");
    assert_eq!(view.len(), 40);
    assert_eq!(view.bytes().len(), 44);
    assert_eq!(view.tcp_payload(), Some(&b""[..]));
    assert_eq!(extract_tcp_payload(&packet), Ok(&b""[..]));
}

#[test]
fn truncated_ipv6_tcp_is_rejected() {
    assert_eq!(parse_error(&IPV6_TCP), Some(ParseError::Truncated));
}

#[test]
fn contradictory_ipv6_metadata_is_unsupported() {
    let addr = PacketAddr::outbound().with_ipv6(true);

    assert_eq!(
        PacketView::parse(&TCP_SYN, &addr).err(),
        Some(ParseError::Unsupported),
        "IPv4 bytes marked as IPv6 contradict the capture metadata"
    );
}

#[test]
fn icmp_is_unsupported() {
    assert_eq!(parse_error(&ICMP_ECHO), Some(ParseError::Unsupported));
    assert_eq!(
        parse_error(&patched(&TCP_SYN, 9, 1)),
        Some(ParseError::Unsupported)
    );
}

#[test]
fn fragmented_packet_is_unsupported() {
    assert_eq!(parse_error(&TCP_FRAGMENT), Some(ParseError::Unsupported));

    let mut offset_fragment = TCP_SYN.to_vec();
    offset_fragment[7] = 0x10;
    assert_eq!(parse_error(&offset_fragment), Some(ParseError::Unsupported));
}

#[test]
fn truncated_ip_header_is_rejected() {
    assert_eq!(parse_error(&[]), Some(ParseError::Truncated));
    assert_eq!(parse_error(&TCP_SYN[..10]), Some(ParseError::Truncated));
    assert_eq!(parse_error(&TCP_SYN[..19]), Some(ParseError::Truncated));
    assert_eq!(parse_error(&TCP_SYN[..30]), Some(ParseError::Truncated));
}

#[test]
fn every_truncated_prefix_is_rejected() {
    for len in 0..TCP_SYN.len() {
        assert_eq!(
            parse_error(&TCP_SYN[..len]),
            Some(ParseError::Truncated),
            "prefix of {len} bytes must not parse"
        );
    }
}

#[test]
fn invalid_ihl_is_malformed() {
    assert_eq!(
        parse_error(&patched(&TCP_SYN, 0, 0x44)),
        Some(ParseError::Malformed)
    );
}

#[test]
fn total_length_shorter_than_header_is_malformed() {
    let mut packet = TCP_SYN.to_vec();
    packet[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(parse_error(&packet), Some(ParseError::Malformed));
}

#[test]
fn tcp_data_offset_below_minimum_is_malformed() {
    assert_eq!(
        parse_error(&patched(&TCP_SYN, 32, 0x40)),
        Some(ParseError::Malformed)
    );
}

#[test]
fn truncated_tcp_header_is_rejected() {
    let mut packet = TCP_SYN[..30].to_vec();
    packet[2..4].copy_from_slice(&30u16.to_be_bytes());
    assert_eq!(parse_error(&packet), Some(ParseError::Truncated));
}

#[test]
fn truncated_udp_header_is_rejected() {
    let mut packet = UDP_DNS[..24].to_vec();
    packet[2..4].copy_from_slice(&24u16.to_be_bytes());
    assert_eq!(parse_error(&packet), Some(ParseError::Truncated));
}

#[test]
fn udp_length_below_header_is_malformed() {
    let mut too_short = UDP_DNS.to_vec();
    too_short[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(parse_error(&too_short), Some(ParseError::Malformed));
}

#[test]
fn udp_datagram_shorter_than_declared_length_is_truncated() {
    let mut too_long = UDP_DNS.to_vec();
    too_long[24..26].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(parse_error(&too_long), Some(ParseError::Truncated));
}

#[test]
fn extract_tcp_payload_returns_only_the_payload() {
    assert_eq!(extract_tcp_payload(&TCP_PAYLOAD), Ok(&b"hello"[..]));
    assert_eq!(extract_tcp_payload(&TCP_SYN), Ok(&b""[..]));
    assert_eq!(extract_tcp_payload(&UDP_DNS), Err(ParseError::Unsupported));
    assert_eq!(
        extract_tcp_payload(&TCP_SYN[..30]),
        Err(ParseError::Truncated)
    );
}

#[test]
fn ipv4_header_checksum_matches_the_valid_literal() {
    assert_eq!(ipv4_header_checksum(&TCP_SYN), Ok(0x30b7));
    assert_eq!(ipv4_header_checksum(&TCP_OPTIONS), Ok(0x9414));
    assert_eq!(ipv4_header_checksum(&UDP_DNS), Ok(0x3c87));
    assert_eq!(ipv4_header_checksum(&ICMP_ECHO), Ok(0x3c9e));
    assert!(ipv4_checksum_valid(&TCP_SYN));
    assert!(ipv4_checksum_valid(&TCP_OPTIONS));
    assert!(ipv4_checksum_valid(&UDP_DNS));
    assert!(ipv4_checksum_valid(&ICMP_ECHO));
}

#[test]
fn fix_ipv4_checksum_restores_a_corrupted_field() {
    let mut packet = TCP_SYN;
    packet[10..12].fill(0);
    assert!(!ipv4_checksum_valid(&packet));

    assert_eq!(fix_ipv4_checksum(&mut packet), Ok(()));
    assert_eq!(packet, TCP_SYN);
    assert!(ipv4_checksum_valid(&packet));
}

#[test]
fn fix_tcp_checksum_restores_a_corrupted_field() {
    let mut packet = TCP_PAYLOAD;
    packet[36..38].fill(0);
    assert!(!tcp_checksum_valid(&packet));

    assert_eq!(fix_tcp_checksum(&mut packet), Ok(()));
    assert_eq!(packet, TCP_PAYLOAD);
    assert!(tcp_checksum_valid(&packet));
}

#[test]
fn fix_tcp_checksum_writes_at_the_ip_option_adjusted_offset() {
    // IHL is 6 but the TCP data offset is 5, so the IP header is 24 bytes and
    // the TCP header is 20. The checksum field sits at 24 + 16 = 40, not at
    // 20 + 16 = 36, which is where a TCP-header-relative or minimum-length
    // base would put it.
    let mut packet = TCP_IP_OPTIONS_ONLY;
    packet[40..42].fill(0);
    assert!(!tcp_checksum_valid(&packet));
    let zeroed = packet;

    let expected = !ones_sum(&pseudo_header_and_segment(&zeroed));
    assert_eq!(
        expected, 0x14db,
        "hand-checked RFC 1071 value for the fixture"
    );

    assert_eq!(fix_tcp_checksum(&mut packet), Ok(()));

    assert_eq!(
        &packet[40..42],
        &[0x14, 0xdb][..],
        "the checksum field follows the 24-byte IP header, not the TCP header"
    );
    assert_eq!(
        &packet[36..40],
        &zeroed[36..40],
        "the write must not spill into the TCP header bytes before the checksum"
    );
    assert_eq!(
        &packet[44..],
        &TCP_IP_OPTIONS_ONLY[44..],
        "the payload must stay untouched"
    );
    assert_eq!(packet, TCP_IP_OPTIONS_ONLY);
    assert!(ipv4_checksum_valid(&packet));
    assert!(tcp_checksum_valid(&packet));
}

#[test]
fn tcp_checksum_covers_the_payload() {
    let mut packet = TCP_PAYLOAD;
    packet[42] ^= 0xff;
    assert!(
        !tcp_checksum_valid(&packet),
        "a payload edit must invalidate the TCP checksum"
    );

    assert_eq!(fix_tcp_checksum(&mut packet), Ok(()));
    assert!(tcp_checksum_valid(&packet));
    assert!(ipv4_checksum_valid(&packet));
}

#[test]
fn tcp_checksum_ignores_the_ttl() {
    let mut packet = TCP_SYN;
    packet[8] -= 1;
    assert!(!ipv4_checksum_valid(&packet));
    assert!(tcp_checksum_valid(&packet));

    assert_eq!(fix_ipv4_checksum(&mut packet), Ok(()));
    assert!(ipv4_checksum_valid(&packet));
    assert!(tcp_checksum_valid(&packet));
    assert_eq!(&packet[36..38], &TCP_SYN[36..38]);
}

#[test]
fn fix_tcp_checksum_rejects_non_tcp() {
    let mut packet = UDP_DNS;
    assert_eq!(fix_tcp_checksum(&mut packet), Err(ParseError::Unsupported));
    assert_eq!(packet, UDP_DNS);
}

#[test]
fn fix_ipv4_checksum_rejects_udp_without_mutation() {
    let mut packet = UDP_DNS;
    packet[10..12].fill(0);
    assert!(!ipv4_checksum_valid(&packet));
    let before = packet;

    assert_eq!(fix_ipv4_checksum(&mut packet), Err(ParseError::Unsupported));
    assert_eq!(packet, before);
}

#[test]
fn fix_checksums_reject_truncated_packets() {
    let mut short = TCP_SYN[..10].to_vec();
    assert_eq!(fix_ipv4_checksum(&mut short), Err(ParseError::Truncated));
    assert_eq!(fix_tcp_checksum(&mut short), Err(ParseError::Truncated));
    assert_eq!(short, TCP_SYN[..10]);

    let mut tcp_short = TCP_SYN[..30].to_vec();
    tcp_short[2..4].copy_from_slice(&30u16.to_be_bytes());
    assert_eq!(fix_tcp_checksum(&mut tcp_short), Err(ParseError::Truncated));
}

#[test]
fn checksum16_matches_the_rfc1071_example() {
    let example = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(sum16(&example), 0xddf2);
    assert_eq!(checksum16(&example), 0x220d);
    assert_eq!(checksum16(&[0x00, 0x00]), u16::MAX);
}

#[test]
fn tcp_checksum_matches_the_valid_literal() {
    assert_eq!(tcp_checksum(&TCP_SYN), Ok(0xadaf));
    assert_eq!(tcp_checksum(&TCP_PAYLOAD), Ok(0x396f));
    assert_eq!(tcp_checksum(&TCP_OPTIONS), Ok(0xfe04));
    assert!(tcp_checksum_valid(&TCP_SYN));
    assert!(tcp_checksum_valid(&TCP_PAYLOAD));
    assert!(tcp_checksum_valid(&TCP_OPTIONS));
}

/// Read-only parse contract: a rejected packet yields an error and the
/// record stays byte-identical, so a caller can forward it unchanged.
///
/// Mutable fail-open lives in `adpi-core`, where forwarding is observable:
/// `tests/fail_open.rs::valid_and_malformed_packets_are_never_dropped` and
/// `tests/pipeline.rs::malformed_packet_is_forwarded_unchanged`.
#[test]
fn malformed_packets_are_rejected_without_touching_the_record() {
    let mut tcp_short = TCP_SYN[..30].to_vec();
    tcp_short[2..4].copy_from_slice(&30u16.to_be_bytes());
    let mut bad_udp_length = UDP_DNS.to_vec();
    bad_udp_length[24..26].copy_from_slice(&7u16.to_be_bytes());

    let cases: Vec<(&str, Vec<u8>, ParseError)> = vec![
        ("empty", Vec::new(), ParseError::Truncated),
        (
            "short ip header",
            TCP_SYN[..10].to_vec(),
            ParseError::Truncated,
        ),
        ("short tcp header", tcp_short, ParseError::Truncated),
        ("ipv6 truncated", IPV6_TCP.to_vec(), ParseError::Truncated),
        ("icmp", ICMP_ECHO.to_vec(), ParseError::Unsupported),
        ("fragment", TCP_FRAGMENT.to_vec(), ParseError::Unsupported),
        (
            "invalid ihl",
            patched(&TCP_SYN, 0, 0x44),
            ParseError::Malformed,
        ),
        ("bad udp length", bad_udp_length, ParseError::Malformed),
    ];

    for (name, bytes, expected) in cases {
        let addr = PacketAddr::outbound().with_loopback(true);
        let packet = PacketRecord::new(bytes, addr);
        let snapshot = packet.clone();

        // Parsing borrows the record immutably, so the assertion guards the
        // read-only contract; core tests cover forwarding behaviour.
        let error = PacketView::parse(&packet.bytes, &packet.addr).err();
        assert_eq!(
            error,
            Some(expected),
            "{name} must be reported as {expected:?}"
        );
        assert_eq!(
            packet, snapshot,
            "{name} must be forwarded unchanged after a parse failure"
        );
    }
}

#[test]
fn parsing_a_valid_packet_leaves_the_record_intact() {
    let addr = PacketAddr::outbound().with_loopback(true);
    let packet = PacketRecord::new(TCP_SYN.to_vec(), addr);
    let snapshot = packet.clone();

    let flow = PacketView::parse(&packet.bytes, &packet.addr)
        .expect("a well-formed packet parses")
        .flow_key();

    assert_eq!(flow.dst_port, 443);
    assert_eq!(
        packet, snapshot,
        "a successful parse must not mutate the packet"
    );
}
