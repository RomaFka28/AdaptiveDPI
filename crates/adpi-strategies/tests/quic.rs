//! Round-trip tests for the fake QUIC Initial builder.
//!
//! A synthetic outbound IPv4/UDP datagram is the captured input. The builder
//! emits fakes, and the production parser decrypts them back to the decoy SNI.

use adpi_model::{DomainName, PacketAddr, PacketRecord};
use adpi_packet::{checksum16, parse_quic_initial, sum16, PacketView};
use adpi_strategies::quic_fake::{fake_initial, QuicFakeProfile};
use adpi_strategies::OutPacketKind;

const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
const CLIENT_PORT: u16 = 51_515;
const QUIC_PORT: u16 = 443;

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

fn profile(host: &str, ttl: u8, repeats: u8) -> QuicFakeProfile {
    QuicFakeProfile::new(domain(host), ttl, repeats).expect("valid profile")
}

fn assert_udp_checksum(packet: &PacketRecord) {
    let bytes = &packet.bytes;
    let udp_len = bytes.len() - 20;
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&bytes[12..16]);
    pseudo.extend_from_slice(&bytes[16..20]);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&bytes[20..]);
    assert_eq!(sum16(&bytes[..20]), u16::MAX, "IPv4 header checksum");
    assert_eq!(sum16(&pseudo), u16::MAX, "UDP checksum");
}

#[test]
fn fake_initial_round_trips_through_the_production_parser() {
    let input = udp_packet(QUIC_PORT, &[0u8; 1200]);
    let original = input.clone();
    let view = PacketView::parse(&input.bytes, &input.addr).expect("fixture parses");
    let profile = profile("decoy.example.org", 4, 3);

    let fakes = fake_initial(&view, &profile);
    assert_eq!(fakes.len(), 3, "repeats controls the number of fakes");
    assert_eq!(input, original, "the captured datagram is untouched");

    for fake in &fakes {
        assert_eq!(fake.kind, OutPacketKind::Fake);
        assert!(fake.impostor, "fakes are impostor packets");
        assert!(fake.address.impostor);

        let record = PacketRecord::new(fake.bytes.clone(), fake.address);
        let parsed = PacketView::parse(&record.bytes, &record.addr).expect("fake parses");
        let udp = parsed.udp().expect("fake is UDP");
        assert_eq!(udp.header.dst_port, QUIC_PORT);
        assert_eq!(parsed.ipv4().ttl, 4, "the profile TTL is applied");
        assert_eq!(parsed.ipv4().protocol, 17);
        assert!(
            udp.payload.len() >= 1200,
            "a client Initial datagram is at least 1200 bytes, got {}",
            udp.payload.len()
        );
        assert_udp_checksum(&record);

        let initial = parse_quic_initial(udp.payload).expect("fake decrypts");
        assert_eq!(initial.version, 1);
        assert_eq!(initial.dcid.len(), 8);
        assert_eq!(initial.packet_number, 0);
        assert_eq!(initial.sni.as_deref(), Some("decoy.example.org"));
        assert!(initial.crypto_len.is_some());
    }

    assert_eq!(
        fakes[0].bytes, fakes[1].bytes,
        "repeats are identical copies"
    );
    assert_eq!(fakes[1].bytes, fakes[2].bytes);
}

#[test]
fn different_captures_produce_different_connection_ids() {
    let first = udp_packet(QUIC_PORT, &[1u8; 1200]);
    let second = udp_packet(QUIC_PORT, &[2u8; 1200]);
    let profile = profile("decoy.example.org", 3, 1);

    let first_view = PacketView::parse(&first.bytes, &first.addr).expect("parses");
    let second_view = PacketView::parse(&second.bytes, &second.addr).expect("parses");
    let first_fakes = fake_initial(&first_view, &profile);
    let second_fakes = fake_initial(&second_view, &profile);
    assert_eq!(first_fakes.len(), 1);
    assert_eq!(second_fakes.len(), 1);

    let first_parsed = PacketView::parse(&first_fakes[0].bytes, &first_fakes[0].address)
        .expect("first fake parses");
    let second_parsed = PacketView::parse(&second_fakes[0].bytes, &second_fakes[0].address)
        .expect("second fake parses");
    let first_initial =
        parse_quic_initial(first_parsed.udp().expect("udp").payload).expect("first decrypts");
    let second_initial =
        parse_quic_initial(second_parsed.udp().expect("udp").payload).expect("second decrypts");
    assert_ne!(first_initial.dcid, second_initial.dcid);
    assert_ne!(first_fakes[0].bytes, second_fakes[0].bytes);
}

#[test]
fn only_udp_443_gets_a_fake() {
    let profile = profile("decoy.example.org", 3, 1);

    let dns = udp_packet(53, &[0u8; 64]);
    let view = PacketView::parse(&dns.bytes, &dns.addr).expect("parses");
    assert!(fake_initial(&view, &profile).is_empty());

    let tcp = adpi_strategies_tcp_fixture();
    let view = PacketView::parse(&tcp.bytes, &tcp.addr).expect("parses");
    assert!(fake_initial(&view, &profile).is_empty());
}

/// Minimal IPv4/TCP packet: the fake builder must ignore non-UDP captures.
fn adpi_strategies_tcp_fixture() -> PacketRecord {
    let mut bytes = vec![0u8; 40];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&CLIENT_IP);
    bytes[16..20].copy_from_slice(&SERVER_IP);
    let header = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header.to_be_bytes());
    bytes[20..22].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    bytes[22..24].copy_from_slice(&QUIC_PORT.to_be_bytes());
    bytes[32] = 0x50;
    let mut pseudo = Vec::with_capacity(12 + 20);
    pseudo.extend_from_slice(&CLIENT_IP);
    pseudo.extend_from_slice(&SERVER_IP);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&20u16.to_be_bytes());
    pseudo.extend_from_slice(&bytes[20..]);
    let checksum = checksum16(&pseudo);
    let checksum = if checksum == 0 { u16::MAX } else { checksum };
    bytes[36..38].copy_from_slice(&checksum.to_be_bytes());
    PacketRecord::new(bytes, PacketAddr::outbound())
}

#[test]
fn profile_ranges_are_enforced() {
    let host = domain("decoy.example.org");
    assert!(QuicFakeProfile::new(host.clone(), 0, 1).is_err());
    assert!(QuicFakeProfile::new(host.clone(), 9, 1).is_err());
    assert!(QuicFakeProfile::new(host.clone(), 1, 0).is_err());
    assert!(QuicFakeProfile::new(host, 1, 9).is_err());
}
