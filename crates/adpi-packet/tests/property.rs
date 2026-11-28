//! Property tests for the packet parser.
//!
//! The parser consumes untrusted bytes, so these tests assert the three
//! invariants the pipeline depends on: no panic, no view longer than the input,
//! and a correct checksum after a header or payload edit.

use adpi_model::PacketAddr;
use adpi_packet::{extract_tcp_payload, fix_ipv4_checksum, fix_tcp_checksum, PacketView};
use proptest::prelude::*;

/// Independent RFC 1071 reference implementation for the assertions below.
fn ones_sum(data: &[u8]) -> u16 {
    let mut acc: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in chunks.by_ref() {
        acc += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [tail] = chunks.remainder() {
        acc += u32::from(*tail) << 8;
    }
    while acc > u32::from(u16::MAX) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn internet_checksum(data: &[u8]) -> u16 {
    let value = !ones_sum(data);
    if value == 0 {
        u16::MAX
    } else {
        value
    }
}

/// Field values used to synthesise a structurally valid IPv4/TCP packet.
#[derive(Debug)]
struct TcpSpec {
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: Vec<u8>,
}

/// Builds a structurally valid IPv4/TCP packet from the given values.
fn build_tcp_packet(spec: &TcpSpec) -> Vec<u8> {
    let total_len = 40 + spec.payload.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&spec.src);
    packet[16..20].copy_from_slice(&spec.dst);
    packet[20..22].copy_from_slice(&spec.src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&spec.dst_port.to_be_bytes());
    packet[24..28].copy_from_slice(&spec.seq.to_be_bytes());
    packet[28..32].copy_from_slice(&spec.ack.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = spec.flags;
    packet[34..36].copy_from_slice(&spec.window.to_be_bytes());
    packet[40..].copy_from_slice(&spec.payload);

    let ipv4 = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ipv4.to_be_bytes());

    let tcp = {
        let segment = &packet[20..];
        let mut buffer = Vec::with_capacity(12 + segment.len());
        buffer.extend_from_slice(&spec.src);
        buffer.extend_from_slice(&spec.dst);
        buffer.push(0);
        buffer.push(6);
        buffer.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        buffer.extend_from_slice(&segment[..16]);
        buffer.extend_from_slice(&segment[18..]);
        internet_checksum(&buffer)
    };
    packet[36..38].copy_from_slice(&tcp.to_be_bytes());

    packet
}

fn ipv4_tcp_packet() -> impl Strategy<Value = Vec<u8>> {
    (
        any::<[u8; 4]>(),
        any::<[u8; 4]>(),
        any::<u16>(),
        any::<u16>(),
        any::<u32>(),
        any::<u32>(),
        any::<u8>(),
        any::<u16>(),
        prop::collection::vec(any::<u8>(), 0..=64),
    )
        .prop_map(
            |(src, dst, src_port, dst_port, seq, ack, flags, window, payload)| TcpSpec {
                src,
                dst,
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
                payload,
            },
        )
        .prop_map(|spec| build_tcp_packet(&spec))
}

fn packet_or_noise() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => ipv4_tcp_packet(),
        1 => prop::collection::vec(any::<u8>(), 0..=512),
    ]
}

fn pseudo_header_and_segment(packet: &[u8]) -> Vec<u8> {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let segment = &packet[header_len..total_len];

    let mut buffer = Vec::with_capacity(12 + segment.len());
    buffer.extend_from_slice(&packet[12..20]);
    buffer.push(0);
    buffer.push(6);
    buffer.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buffer.extend_from_slice(segment);
    buffer
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=256)) {
        let addr = PacketAddr::outbound();
        let _ = PacketView::parse(&bytes, &addr);
        let _ = extract_tcp_payload(&bytes);

        let mut reparsed = bytes.clone();
        let _ = fix_ipv4_checksum(&mut reparsed);
        let _ = fix_tcp_checksum(&mut reparsed);
    }

    #[test]
    fn parsed_lengths_never_exceed_input(bytes in packet_or_noise()) {
        if let Ok(view) = PacketView::parse(&bytes, &PacketAddr::outbound()) {
            prop_assert!(view.len() <= bytes.len());
            prop_assert_eq!(view.bytes().len(), bytes.len());
            prop_assert!(usize::from(view.ipv4().header_len) <= bytes.len());
            prop_assert!(usize::from(view.ipv4().total_len) <= bytes.len());
            prop_assert!(view.payload().len() <= bytes.len());
            if let Some(payload) = view.tcp_payload() {
                prop_assert!(payload.len() <= bytes.len());
            }
        }
    }

    #[test]
    fn ipv4_checksum_valid_after_ttl_mutation(packet in ipv4_tcp_packet()) {
        let mut mutated = packet.clone();
        mutated[8] = mutated[8].wrapping_sub(1);

        let repaired = fix_ipv4_checksum(&mut mutated);
        prop_assert!(repaired.is_ok());
        prop_assert_eq!(ones_sum(&mutated[..20]), u16::MAX);

        // TTL is outside the TCP pseudo header, so the TCP checksum still holds.
        prop_assert_eq!(&mutated[36..38], &packet[36..38]);
        prop_assert_eq!(ones_sum(&pseudo_header_and_segment(&mutated)), u16::MAX);
    }

    #[test]
    fn tcp_checksum_repair_covers_payload(packet in ipv4_tcp_packet()) {
        let mut mutated = packet.clone();
        let last = mutated.len() - 1;
        mutated[last] ^= 0xff;

        let repaired = fix_tcp_checksum(&mut mutated);
        prop_assert!(repaired.is_ok());
        prop_assert_eq!(ones_sum(&pseudo_header_and_segment(&mutated)), u16::MAX);
        prop_assert_eq!(ones_sum(&mutated[..20]), u16::MAX);
    }

    #[test]
    fn checksum_repair_is_idempotent(packet in ipv4_tcp_packet()) {
        let mut repaired = packet.clone();
        fix_ipv4_checksum(&mut repaired).unwrap();
        fix_tcp_checksum(&mut repaired).unwrap();
        prop_assert_eq!(&repaired, &packet);

        let mut again = repaired.clone();
        fix_ipv4_checksum(&mut again).unwrap();
        fix_tcp_checksum(&mut again).unwrap();
        prop_assert_eq!(again, repaired);
    }
}
