//! Unit tests for IPv6 header parsing, extension header handling, and RFC 8200 checksums.

use std::net::{IpAddr, Ipv6Addr};

use adpi_model::PacketAddr;
use adpi_packet::{
    extract_tcp_payload, fix_ipv4_checksum, fix_tcp_checksum, ipv6_tcp_checksum, ipv6_udp_checksum,
    tcp_checksum, PacketView, ParseError, IPPROTO_AH, IPPROTO_DSTOPT, IPPROTO_ESP,
    IPPROTO_FRAGMENT, IPPROTO_HOPOPT, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP, IPV6_HEADER_LEN,
};

const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
const DST_V6: Ipv6Addr = Ipv6Addr::new(0x2a00, 0x1450, 0x400f, 0x0800, 0, 0, 0, 0x200e);

fn build_ipv6_packet(
    next_header: u8,
    hop_limit: u8,
    ext_headers: &[(u8, Vec<u8>)],
    transport: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::new();
    let first_next = ext_headers.first().map_or(next_header, |(nh, _)| *nh);
    for (idx, (_, body)) in ext_headers.iter().enumerate() {
        let following = ext_headers.get(idx + 1).map_or(next_header, |(nh, _)| *nh);
        assert!(body.len() >= 8 && body.len() % 8 == 0);
        let mut ext = body.clone();
        ext[0] = following;
        ext[1] = u8::try_from(body.len() / 8 - 1).expect("ext hdr len");
        payload.extend_from_slice(&ext);
    }
    payload.extend_from_slice(transport);

    let payload_len = u16::try_from(payload.len()).expect("payload len fits u16");
    let mut packet = Vec::with_capacity(IPV6_HEADER_LEN + payload.len());
    // Version 6, traffic class 0x2c, flow label 0x12345.
    packet.extend_from_slice(&[0x62, 0xc1, 0x23, 0x45]);
    packet.extend_from_slice(&payload_len.to_be_bytes());
    packet.push(first_next);
    packet.push(hop_limit);
    packet.extend_from_slice(&SRC_V6.octets());
    packet.extend_from_slice(&DST_V6.octets());
    packet.extend_from_slice(&payload);
    packet
}

fn build_tcp_segment(src_port: u16, dst_port: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut seg = vec![0u8; 20 + data.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[12] = 0x50;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
    seg[20..].copy_from_slice(data);
    seg
}

fn build_udp_datagram(src_port: u16, dst_port: u16, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + data.len()).expect("udp len");
    let mut dgram = vec![0u8; usize::from(len)];
    dgram[0..2].copy_from_slice(&src_port.to_be_bytes());
    dgram[2..4].copy_from_slice(&dst_port.to_be_bytes());
    dgram[4..6].copy_from_slice(&len.to_be_bytes());
    dgram[8..].copy_from_slice(data);
    dgram
}

#[test]
fn parses_plain_ipv6_tcp_packet_and_exposes_fields() {
    let tcp = build_tcp_segment(51515, 443, 0x0102_0304, 0x18, b"hello");
    let mut packet = build_ipv6_packet(IPPROTO_TCP, 64, &[], &tcp);
    fix_tcp_checksum(&mut packet).expect("ipv6 tcp checksum");

    let addr = PacketAddr::outbound().with_ipv6(true);
    let view = PacketView::parse(&packet, &addr).expect("valid ipv6 tcp");

    assert!(view.is_ipv6());
    assert!(view.ipv4().is_none());
    let hdr = view.ipv6().expect("ipv6 header");
    assert_eq!(hdr.traffic_class, 0x2c);
    assert_eq!(hdr.flow_label, 0x12345);
    assert_eq!(hdr.hop_limit, 64);
    assert_eq!(hdr.next_header, IPPROTO_TCP);
    assert_eq!(hdr.header_len, IPV6_HEADER_LEN);
    assert_eq!(hdr.src, SRC_V6);
    assert_eq!(hdr.dst, DST_V6);
    assert_eq!(view.ttl(), 64);
    assert_eq!(view.ip_header_len(), IPV6_HEADER_LEN);
    assert_eq!(view.len(), packet.len());
    assert_eq!(view.tcp_payload(), Some(&b"hello"[..]));
    assert_eq!(extract_tcp_payload(&packet), Ok(&b"hello"[..]));

    let key = view.flow_key();
    assert_eq!(key.src_ip, IpAddr::V6(SRC_V6));
    assert_eq!(key.dst_ip, IpAddr::V6(DST_V6));
    assert_eq!(key.src_port, 51515);
    assert_eq!(key.dst_port, 443);
}

#[test]
fn rejects_mismatched_ipv4_metadata_for_ipv6_bytes() {
    let tcp = build_tcp_segment(51515, 443, 1, 0x02, b"");
    let packet = build_ipv6_packet(IPPROTO_TCP, 64, &[], &tcp);
    let addr = PacketAddr::outbound().with_ipv6(false);
    assert_eq!(
        PacketView::parse(&packet, &addr).err(),
        Some(ParseError::Unsupported)
    );
}

#[test]
fn skips_hop_by_hop_routing_and_dstopt_extension_headers() {
    let tcp = build_tcp_segment(40000, 443, 9, 0x18, b"ext!");
    let exts = vec![
        (IPPROTO_HOPOPT, vec![0u8; 8]),
        (IPPROTO_ROUTING, vec![0u8; 16]),
        (IPPROTO_DSTOPT, vec![0u8; 8]),
    ];
    let mut packet = build_ipv6_packet(IPPROTO_TCP, 55, &exts, &tcp);
    fix_tcp_checksum(&mut packet).expect("checksum with ext headers");

    let addr = PacketAddr::outbound().with_ipv6(true);
    let view = PacketView::parse(&packet, &addr).expect("parse with ext headers");
    assert_eq!(view.ip_header_len(), IPV6_HEADER_LEN + 8 + 16 + 8);
    assert_eq!(view.ipv6().expect("v6").next_header, IPPROTO_TCP);
    assert_eq!(view.tcp_payload(), Some(&b"ext!"[..]));
    assert_eq!(view.ttl(), 55);

    let stored = u16::from_be_bytes([
        packet[view.ip_header_len() + 16],
        packet[view.ip_header_len() + 17],
    ]);
    assert_eq!(tcp_checksum(&packet), Ok(stored));
}

#[test]
fn rejects_fragment_esp_ah_and_unknown_next_headers() {
    let dummy = vec![0u8; 20];
    let addr = PacketAddr::outbound().with_ipv6(true);
    for proto in [
        IPPROTO_FRAGMENT,
        IPPROTO_ESP,
        IPPROTO_AH,
        58, /* ICMPv6 */
        99,
    ] {
        let packet = build_ipv6_packet(proto, 64, &[], &dummy);
        assert_eq!(
            PacketView::parse(&packet, &addr).err(),
            Some(ParseError::Unsupported),
            "proto {proto} must be rejected"
        );
    }
}

#[test]
fn rejects_truncated_and_malformed_extension_headers() {
    let addr = PacketAddr::outbound().with_ipv6(true);

    // Extension header declares 16 bytes, but payload only has 8 bytes.
    let mut malformed = vec![0u8; IPV6_HEADER_LEN + 8];
    malformed[0] = 0x60;
    malformed[4..6].copy_from_slice(&8u16.to_be_bytes());
    malformed[6] = IPPROTO_HOPOPT;
    malformed[7] = 64;
    malformed[IPV6_HEADER_LEN] = IPPROTO_TCP;
    malformed[IPV6_HEADER_LEN + 1] = 1; // (1 + 1) * 8 = 16 > 8
    assert_eq!(
        PacketView::parse(&malformed, &addr).err(),
        Some(ParseError::Malformed)
    );

    // Truncated before payload_len.
    let tcp = build_tcp_segment(1234, 443, 1, 0x02, b"");
    let packet = build_ipv6_packet(IPPROTO_TCP, 64, &[], &tcp);
    assert_eq!(
        PacketView::parse(&packet[..packet.len() - 1], &addr).err(),
        Some(ParseError::Truncated)
    );
}

#[test]
fn rejects_routing_header_with_nonzero_segments_left() {
    let addr = PacketAddr::outbound().with_ipv6(true);
    let tcp = build_tcp_segment(40000, 443, 9, 0x18, b"ext!");
    let mut routing = vec![0u8; 16];
    routing[3] = 1; // segments_left != 0 (RFC 8200 §4.4)
    let packet = build_ipv6_packet(IPPROTO_TCP, 55, &[(IPPROTO_ROUTING, routing)], &tcp);
    assert_eq!(
        PacketView::parse(&packet, &addr).err(),
        Some(ParseError::Unsupported)
    );
}

#[test]
fn ipv6_tcp_and_udp_checksums_and_badsum_contract() {
    let tcp = build_tcp_segment(50000, 443, 42, 0x18, b"payload-123");
    let mut packet = build_ipv6_packet(IPPROTO_TCP, 64, &[], &tcp);
    let before = packet.clone();

    // fix_ipv4_checksum refuses IPv6 without mutating bytes.
    assert_eq!(fix_ipv4_checksum(&mut packet), Err(ParseError::Unsupported));
    assert_eq!(packet, before);

    // fix_tcp_checksum computes RFC 8200 pseudo-header checksum.
    let expected = ipv6_tcp_checksum(SRC_V6, DST_V6, &tcp).expect("ipv6_tcp_checksum");
    assert_eq!(fix_tcp_checksum(&mut packet), Ok(()));
    let stored = u16::from_be_bytes([packet[IPV6_HEADER_LEN + 16], packet[IPV6_HEADER_LEN + 17]]);
    assert_eq!(stored, expected);
    assert_eq!(tcp_checksum(&packet), Ok(expected));

    // Hop limit change leaves TCP checksum valid.
    packet[7] = 5;
    assert_eq!(tcp_checksum(&packet), Ok(expected));

    // Corrupting the TCP checksum makes stored != computed.
    packet[IPV6_HEADER_LEN + 16] ^= 0xff;
    let bad = u16::from_be_bytes([packet[IPV6_HEADER_LEN + 16], packet[IPV6_HEADER_LEN + 17]]);
    assert_ne!(bad, expected);

    // IPv6 UDP checksum helper produces a non-zero RFC 8200 checksum.
    let udp = build_udp_datagram(53000, 443, b"quic-probe");
    let udp_sum = ipv6_udp_checksum(SRC_V6, DST_V6, &udp).expect("ipv6_udp_checksum");
    assert_ne!(udp_sum, 0);
    let udp_packet = build_ipv6_packet(IPPROTO_UDP, 64, &[], &udp);
    let addr = PacketAddr::outbound().with_ipv6(true);
    let view = PacketView::parse(&udp_packet, &addr).expect("ipv6 udp parses");
    assert!(view.udp().is_some());
    assert_eq!(view.payload(), b"quic-probe");
}
