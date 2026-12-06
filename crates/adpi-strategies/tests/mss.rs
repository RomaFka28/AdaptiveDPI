//! MSS segmentation of plan outputs.
//!
//! Every packet is synthetic and built from RFC 5737 documentation addresses.
//! The tests cover contiguous chunking, preserved roles and impostor marks, the
//! PSH rule, control segments, the hard output cap and bit-identical pass-through.

use adpi_model::{PacketAddr, PacketRecord};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, tcp_checksum, PacketView,
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use adpi_strategies::mss::{limit_plan, MAX_PLAN_OUTPUTS};
use adpi_strategies::{OutPacket, OutPacketKind, TransformPlan};

const SRC_IP: [u8; 4] = [203, 0, 113, 10];
const DST_IP: [u8; 4] = [198, 51, 100, 20];
const SRC_PORT: u16 = 50_000;
const DST_PORT: u16 = 443;
const SEQ: u32 = 0x1122_3344;

fn outbound_addr() -> PacketAddr {
    PacketAddr::outbound()
}

fn fake_addr() -> PacketAddr {
    PacketAddr::outbound().with_impostor(true)
}

fn preserved_fake_addr() -> PacketAddr {
    fake_addr().with_preserve_tcp_checksum(true)
}

fn tcp_packet(payload: &[u8], seq: u32, flags: u8) -> Vec<u8> {
    let total_len = u16::try_from(20 + 20 + payload.len()).expect("test packet fits IPv4");
    let mut packet = vec![0_u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&SRC_IP);
    packet[16..20].copy_from_slice(&DST_IP);
    packet[20..22].copy_from_slice(&SRC_PORT.to_be_bytes());
    packet[22..24].copy_from_slice(&DST_PORT.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[28..32].copy_from_slice(&0_u32.to_be_bytes());
    packet[32] = 5 << 4;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&0xffff_u16.to_be_bytes());
    packet.extend_from_slice(payload);
    fix_ipv4_checksum(&mut packet).expect("IPv4 checksum");
    fix_tcp_checksum(&mut packet).expect("TCP checksum");
    packet
}

fn record(payload: &[u8], seq: u32, flags: u8) -> PacketRecord {
    PacketRecord::new(tcp_packet(payload, seq, flags), outbound_addr())
}

fn output(payload: &[u8], seq: u32, flags: u8, kind: OutPacketKind, impostor: bool) -> OutPacket {
    OutPacket {
        bytes: tcp_packet(payload, seq, flags),
        kind,
        address: if impostor {
            fake_addr()
        } else {
            outbound_addr()
        },
        impostor,
    }
}

fn plan(outputs: Vec<OutPacket>, fake_packets: Vec<OutPacket>) -> TransformPlan {
    TransformPlan {
        original: record(b"", SEQ, TCP_FLAG_PSH | TCP_FLAG_ACK),
        outputs,
        fake_packets,
        seq_delta: 0,
    }
}

fn payload_of(packet: &OutPacket) -> &[u8] {
    let view = PacketView::parse(&packet.bytes, &packet.address).expect("output parses");
    view.tcp_payload().expect("output is TCP")
}

fn seq_of(packet: &OutPacket) -> u32 {
    PacketView::parse(&packet.bytes, &packet.address)
        .expect("output parses")
        .tcp()
        .expect("output is TCP")
        .header
        .seq
}

fn flags_of(packet: &OutPacket) -> u8 {
    PacketView::parse(&packet.bytes, &packet.address)
        .expect("output parses")
        .tcp()
        .expect("output is TCP")
        .header
        .flags
}

fn assert_valid_checksums(packet: &OutPacket) {
    let expected_ip = ipv4_header_checksum(&packet.bytes).expect("IPv4 header");
    assert_eq!(
        &packet.bytes[10..12],
        &expected_ip.to_be_bytes(),
        "IPv4 checksum must be recalculated"
    );
    let expected_tcp = tcp_checksum(&packet.bytes).expect("TCP packet");
    let tcp_start = usize::from(packet.bytes[0] & 0x0f) * 4;
    assert_eq!(
        &packet.bytes[tcp_start + 16..tcp_start + 18],
        &expected_tcp.to_be_bytes(),
        "TCP checksum must cover the new payload"
    );
}

#[test]
fn a_large_fake_is_split_into_contiguous_segments() {
    let payload: Vec<u8> = (0..250_u16).map(|value| value as u8).collect();
    let fake = output(
        &payload,
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Fake,
        true,
    );
    let limited = limit_plan(plan(Vec::new(), vec![fake]), 100).expect("the fake fits in chunks");

    assert_eq!(limited.fake_packets.len(), 3);
    let mut joined = Vec::new();
    for (index, chunk) in limited.fake_packets.iter().enumerate() {
        assert_eq!(chunk.kind, OutPacketKind::Fake, "fakes keep their kind");
        assert!(chunk.impostor, "fakes stay impostor packets");
        assert!(chunk.address.impostor);
        assert!(payload_of(chunk).len() <= 100);
        assert_eq!(
            seq_of(chunk),
            SEQ.wrapping_add(u32::try_from(index * 100).expect("offset fits")),
            "chunks are contiguous from the fake sequence number"
        );
        assert_valid_checksums(chunk);
        joined.extend_from_slice(payload_of(chunk));
    }
    assert_eq!(joined, payload, "the fake payload survives byte for byte");
    assert_eq!(
        flags_of(&limited.fake_packets[0]) & TCP_FLAG_PSH,
        0,
        "an early chunk must not end the application message"
    );
    assert_eq!(
        flags_of(&limited.fake_packets[1]) & TCP_FLAG_PSH,
        0,
        "PSH stays only on the chunk that ends the original packet"
    );
    assert_ne!(
        flags_of(&limited.fake_packets[2]) & TCP_FLAG_PSH,
        0,
        "the last chunk keeps the original PSH"
    );
}

#[test]
fn a_real_segment_larger_than_mss_is_chunked() {
    let payload: Vec<u8> = (0..300_u16).map(|value| value as u8).collect();
    let real = output(
        &payload,
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let limited = limit_plan(plan(vec![real], Vec::new()), 128).expect("the real segment fits");

    assert_eq!(limited.outputs.len(), 3);
    let mut joined = Vec::new();
    for (index, chunk) in limited.outputs.iter().enumerate() {
        assert_eq!(chunk.kind, OutPacketKind::Rewritten);
        assert!(!chunk.impostor, "a real output stays a real output");
        assert!(payload_of(chunk).len() <= 128);
        assert_eq!(
            seq_of(chunk),
            SEQ.wrapping_add(u32::try_from(index * 128).expect("offset fits"))
        );
        assert_valid_checksums(chunk);
        joined.extend_from_slice(payload_of(chunk));
    }
    assert_eq!(joined, payload);
}

#[test]
fn a_plan_that_fits_is_returned_bit_identical() {
    let real = output(
        &[7; 80],
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let fake = output(
        &[9; 90],
        SEQ.wrapping_sub(200),
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Fake,
        true,
    );
    let fitted = plan(vec![real], vec![fake]);

    let limited = limit_plan(fitted.clone(), 128).expect("nothing needs splitting");

    assert_eq!(
        limited, fitted,
        "an already compliant plan must keep the same bytes and order"
    );
}

#[test]
fn empty_non_control_outputs_are_dropped() {
    let empty = output(b"", SEQ, TCP_FLAG_ACK, OutPacketKind::Rewritten, false);
    let data = output(
        &[1; 10],
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let limited = limit_plan(plan(vec![empty, data.clone()], Vec::new()), 100)
        .expect("dropping an empty piece succeeds");
    assert_eq!(limited.outputs, vec![data]);
}

#[test]
fn psh_stays_only_on_the_final_piece_of_the_whole_plan() {
    let first = output(
        &[1; 40],
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let second = output(
        &[2; 5],
        SEQ + 40,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let limited = limit_plan(plan(vec![first, second], Vec::new()), 10).expect("plan fits");
    assert_eq!(limited.outputs.len(), 5);
    for output in &limited.outputs[..limited.outputs.len() - 1] {
        let packet = PacketRecord::new(output.bytes.clone(), output.address);
        let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
        assert_eq!(view.tcp().unwrap().header.flags & TCP_FLAG_PSH, 0);
    }
    let last = limited.outputs.last().unwrap();
    let packet = PacketRecord::new(last.bytes.clone(), last.address);
    let view = PacketView::parse(&packet.bytes, &packet.addr).unwrap();
    assert_ne!(view.tcp().unwrap().header.flags & TCP_FLAG_PSH, 0);
}

#[test]
fn control_segments_are_never_split() {
    let syn = output(b"", SEQ, TCP_FLAG_SYN, OutPacketKind::Rewritten, false);
    let fin = output(
        &[1; 20],
        SEQ,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let rst = output(b"", SEQ, TCP_FLAG_RST, OutPacketKind::Rewritten, false);
    let fitted = plan(vec![syn, fin, rst], Vec::new());

    assert_eq!(
        limit_plan(fitted.clone(), 20).expect("control packets fit"),
        fitted,
        "SYN, FIN and RST must not be duplicated"
    );

    let oversized_fin = output(
        &[1; 200],
        SEQ,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    assert!(
        limit_plan(plan(vec![oversized_fin], Vec::new()), 100).is_none(),
        "a control segment above MSS cannot be made compliant, so it fails closed"
    );
}

#[test]
fn the_hard_output_cap_rejects_an_oversized_plan() {
    let payload = vec![0_u8; MAX_PLAN_OUTPUTS * 10];
    let exact = output(
        &payload,
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    let limited =
        limit_plan(plan(vec![exact], Vec::new()), 10).expect("exactly the cap is allowed");
    assert_eq!(limited.outputs.len(), MAX_PLAN_OUTPUTS);

    let too_many = output(
        &vec![0_u8; MAX_PLAN_OUTPUTS * 10 + 1],
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    assert!(
        limit_plan(plan(vec![too_many], Vec::new()), 10).is_none(),
        "one packet above the cap fails closed"
    );
}

#[test]
fn a_preserved_checksum_fake_stays_corrupt_after_splitting() {
    let payload: Vec<u8> = (0..250_u16).map(|value| value as u8).collect();
    let mut fake = output(
        &payload,
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Fake,
        true,
    );
    fake.address = preserved_fake_addr();
    let tcp_start = usize::from(fake.bytes[0] & 0x0f) * 4;
    fake.bytes[tcp_start + 16] ^= 0xff;

    let limited = limit_plan(plan(Vec::new(), vec![fake]), 100).expect("the fake fits in chunks");

    assert_eq!(limited.fake_packets.len(), 3);
    let mut joined = Vec::new();
    for chunk in &limited.fake_packets {
        assert!(chunk.impostor, "every piece stays a decoy");
        assert!(
            chunk.address.preserve_tcp_checksum,
            "the send directive must survive MSS splitting"
        );
        let expected_ip = ipv4_header_checksum(&chunk.bytes).expect("IPv4 header");
        assert_eq!(
            &chunk.bytes[10..12],
            &expected_ip.to_be_bytes(),
            "the IP checksum must stay valid so the decoy is routed"
        );
        let expected_tcp = tcp_checksum(&chunk.bytes).expect("TCP packet");
        let tcp_start = usize::from(chunk.bytes[0] & 0x0f) * 4;
        assert_ne!(
            &chunk.bytes[tcp_start + 16..tcp_start + 18],
            &expected_tcp.to_be_bytes(),
            "splitting must not repair the decoy checksum"
        );
        joined.extend_from_slice(payload_of(chunk));
    }
    assert_eq!(joined, payload, "the decoy payload survives byte for byte");
}

#[test]
fn a_checksum_directive_on_a_real_output_fails_closed() {
    let mut real = output(
        &[7; 200],
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    real.address = real.address.with_preserve_tcp_checksum(true);

    assert!(
        limit_plan(plan(vec![real], Vec::new()), 100).is_none(),
        "a real segment must never keep a corrupted checksum"
    );
}

#[test]
fn a_zero_mss_fails_closed() {
    let output = output(
        b"payload",
        SEQ,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        OutPacketKind::Rewritten,
        false,
    );
    assert!(limit_plan(plan(vec![output], Vec::new()), 0).is_none());
}
