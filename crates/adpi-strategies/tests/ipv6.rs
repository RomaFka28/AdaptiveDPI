//! Unit tests for IPv6 TCP strategy transformations (`TlsRecordSplit`, `FakeTls`, `HostFakeSplit`).

use std::net::Ipv6Addr;

use adpi_model::{DomainName, PacketAddr, StrategyId};
use adpi_packet::{
    extract_sni, fix_tcp_checksum, tcp_checksum, PacketView, IPPROTO_DSTOPT, IPPROTO_TCP,
    IPV6_HEADER_LEN,
};
use adpi_strategies::{
    FakeClientHelloTemplate, FakeTlsOptions, FakeTlsProfile, HostFakeSplitOptions,
    HostFakeSplitProfile, Strategy, StrategyProfile, TlsRecordSplitProfile, TlsSplitPosition,
};

const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10);
const DST_V6: Ipv6Addr = Ipv6Addr::new(
    0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
);
const SEQ: u32 = 0x1000_0000;

fn outbound_v6() -> PacketAddr {
    PacketAddr::outbound().with_ipv6(true)
}

fn build_ipv6_tcp(
    hop_limit: u8,
    ext_headers: &[(u8, Vec<u8>)],
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&51515u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let mut body = Vec::new();
    let first_next = ext_headers.first().map_or(IPPROTO_TCP, |(nh, _)| *nh);
    for (idx, (_, ext_bytes)) in ext_headers.iter().enumerate() {
        let following = ext_headers.get(idx + 1).map_or(IPPROTO_TCP, |(nh, _)| *nh);
        let mut ext = ext_bytes.clone();
        ext[0] = following;
        ext[1] = u8::try_from(ext.len() / 8 - 1).expect("ext len");
        body.extend_from_slice(&ext);
    }
    body.extend_from_slice(&tcp);

    let payload_len = u16::try_from(body.len()).expect("payload len");
    let mut packet = Vec::with_capacity(IPV6_HEADER_LEN + body.len());
    packet.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    packet.extend_from_slice(&payload_len.to_be_bytes());
    packet.push(first_next);
    packet.push(hop_limit);
    packet.extend_from_slice(&SRC_V6.octets());
    packet.extend_from_slice(&DST_V6.octets());
    packet.extend_from_slice(&body);
    fix_tcp_checksum(&mut packet).expect("ipv6 tcp checksum");
    packet
}

fn hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x5a; 32]);
    body.push(0); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods

    let mut sni_ext = Vec::with_capacity(5 + name.len());
    let list_len = u16::try_from(3 + name.len()).expect("sni list len");
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    let name_len = u16::try_from(name.len()).expect("sni name len");
    sni_ext.extend_from_slice(&name_len.to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut exts = Vec::with_capacity(4 + sni_ext.len() + 4);
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
    exts.extend_from_slice(&u16::try_from(sni_ext.len()).expect("ext len").to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    // Trailing extension so SNI is not the very last byte of the record.
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]); // extended_master_secret

    body.extend_from_slice(&u16::try_from(exts.len()).expect("exts len").to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let hs_len = body.len();
    handshake.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(
        &u16::try_from(handshake.len())
            .expect("rec len")
            .to_be_bytes(),
    );
    record.extend_from_slice(&handshake);
    record
}

fn base_fake_options(sni: &str) -> FakeTlsOptions {
    FakeTlsOptions {
        sni: DomainName::parse(sni).expect("domain"),
        ttl: 4,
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
        template: FakeClientHelloTemplate::Minimal,
    }
}

#[test]
fn ipv6_tls_record_split_preserves_extension_headers_and_checksums() {
    let ch = hello("example.com");
    let exts = [(IPPROTO_DSTOPT, vec![0u8; 8])];
    let packet = build_ipv6_tcp(64, &exts, SEQ, 0x18, &ch);
    let addr = outbound_v6();
    let strategy = Strategy::new(
        StrategyId::new("ipv6_split"),
        StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::new(2).expect("valid split")),
    );

    let plan = strategy.apply_bytes(&packet, &addr);
    assert!(!plan.is_fail_open());
    assert_eq!(plan.outputs.len(), 2);

    let mut reassembled = Vec::new();
    for out in &plan.outputs {
        let view = PacketView::parse(&out.bytes, &addr).expect("valid ipv6 output");
        assert!(view.is_ipv6());
        assert_eq!(view.ip_header_len(), IPV6_HEADER_LEN + 8);
        let stored = u16::from_be_bytes([
            out.bytes[view.ip_header_len() + 16],
            out.bytes[view.ip_header_len() + 17],
        ]);
        assert_eq!(tcp_checksum(&out.bytes), Ok(stored));
        assert_eq!(out.bytes.len(), view.len());
        reassembled.extend_from_slice(view.tcp_payload().expect("tcp payload"));
    }
    assert_eq!(reassembled, ch);
}

#[test]
fn ipv6_fake_tls_sets_hop_limit_and_supports_badsum() {
    let ch = hello("discord.com");
    let packet = build_ipv6_tcp(64, &[], SEQ, 0x18, &ch);
    let addr = outbound_v6();

    let mut opts = base_fake_options("www.google.com");
    opts.ttl = 5;
    opts.badsum = true;
    opts.ip_id_zero = true; // no-op on IPv6
    let strategy = Strategy::new(
        StrategyId::new("ipv6_fake"),
        StrategyProfile::FakeTls(FakeTlsProfile::with_options(opts).expect("valid fake tls")),
    );

    let plan = strategy.apply_bytes(&packet, &addr);
    assert!(!plan.is_fail_open());
    assert_eq!(plan.fake_packets.len(), 1);
    let fake = &plan.fake_packets[0];
    assert!(fake.impostor);
    assert!(fake.address.preserve_tcp_checksum);

    let fake_view = PacketView::parse(&fake.bytes, &addr).expect("valid ipv6 fake");
    assert!(fake_view.is_ipv6());
    assert_eq!(fake_view.ttl(), 5);
    assert_eq!(fake.bytes[7], 5);
    assert_eq!(fake.bytes.len(), fake_view.len());
    assert_eq!(
        extract_sni(fake_view.tcp_payload().expect("fake payload")),
        Ok("www.google.com")
    );
    let stored = u16::from_be_bytes([
        fake.bytes[IPV6_HEADER_LEN + 16],
        fake.bytes[IPV6_HEADER_LEN + 17],
    ]);
    assert_ne!(
        tcp_checksum(&fake.bytes),
        Ok(stored),
        "badsum must corrupt TCP checksum"
    );
}

#[test]
fn ipv6_hostfakesplit_transforms_with_valid_checksums_and_hop_limit() {
    let ch = hello("www.example.com");
    let packet = build_ipv6_tcp(64, &[], SEQ, 0x18, &ch);
    let addr = outbound_v6();

    let strategy = Strategy::new(
        StrategyId::new("ipv6_hostfake"),
        StrategyProfile::HostFakeSplit(
            HostFakeSplitProfile::new(HostFakeSplitOptions {
                fake_host: DomainName::parse("www.google.com").expect("fake host"),
                ttl: 6,
                auto_ttl: None,
                midhost: Some(TlsSplitPosition::MID_SLD),
                disorder_after: true,
                altorder: 0,
                nofake2: false,
                badsum: false,
                tcp_md5: false,
                ip_id_zero: false,
                ack_offset: 0,
            })
            .expect("valid hostfakesplit"),
        ),
    );

    let plan = strategy.apply_bytes(&packet, &addr);
    assert!(!plan.is_fail_open());
    assert!(plan.outputs.len() >= 3);
    for out in &plan.outputs {
        let view = PacketView::parse(&out.bytes, &addr).expect("valid ipv6 segment");
        assert!(view.is_ipv6());
        assert_eq!(out.bytes.len(), view.len());
        let stored = u16::from_be_bytes([
            out.bytes[IPV6_HEADER_LEN + 16],
            out.bytes[IPV6_HEADER_LEN + 17],
        ]);
        assert_eq!(tcp_checksum(&out.bytes), Ok(stored));
    }
}
