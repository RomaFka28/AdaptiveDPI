//! Property-тесты: детерминизм, идемпотентность, контрольные суммы и fail-open.

use adpi_model::{DomainName, PacketAddr, StrategyId};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, tcp_checksum, PacketView,
};
use adpi_strategies::{
    FakeTlsProfile, Strategy, StrategyProfile, TcpSplitProfile, TlsRecordSplitProfile,
};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest, Strategy as _};

const SRC_IP: [u8; 4] = [203, 0, 113, 10];
const DST_IP: [u8; 4] = [198, 51, 100, 20];
const SRC_PORT: u16 = 50_000;
const DST_PORT: u16 = 443;
const SEQ: u32 = 0x1122_3344;
const ACK: u32 = 0x5566_7788;

fn outbound_addr() -> PacketAddr {
    PacketAddr::outbound()
}

fn tcp_packet(payload: &[u8]) -> Vec<u8> {
    let total_len = u16::try_from(20 + 20 + payload.len()).expect("packet fits");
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
    packet[24..28].copy_from_slice(&SEQ.to_be_bytes());
    packet[28..32].copy_from_slice(&ACK.to_be_bytes());
    packet[32] = 5 << 4;
    packet[33] = 0x18;
    packet[34..36].copy_from_slice(&0xffff_u16.to_be_bytes());
    packet.extend_from_slice(payload);
    fix_ipv4_checksum(&mut packet).expect("ipv4");
    fix_tcp_checksum(&mut packet).expect("tcp");
    packet
}

fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend((0..32_u8).map(|value| value.wrapping_mul(11).wrapping_add(0x33)));
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    let list_len = 1 + 2 + name.len();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&u16::try_from(2 + list_len).expect("ext").to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(list_len).expect("list").to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&u16::try_from(name.len()).expect("name").to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&u16::try_from(extensions.len()).expect("exts").to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).expect("handshake");
    let mut handshake = vec![
        0x01,
        ((handshake_len >> 16) & 0xff) as u8,
        ((handshake_len >> 8) & 0xff) as u8,
        (handshake_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);
    let record_len = u16::try_from(handshake.len()).expect("record");
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn tls_record_split(split_at: usize) -> Strategy {
    Strategy::new(
        StrategyId::new("tls_record_split"),
        StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::new(split_at).expect("profile")),
    )
}

fn tcp_split(split_at: usize) -> Strategy {
    Strategy::new(
        StrategyId::new("tcp_split"),
        StrategyProfile::TcpSplit(TcpSplitProfile::new(split_at).expect("profile")),
    )
}

fn fake_tls() -> Strategy {
    Strategy::new(
        StrategyId::new("fake_tls"),
        StrategyProfile::FakeTls(
            FakeTlsProfile::new(
                DomainName::parse("decoy.example").expect("domain"),
                FakeTlsProfile::DEFAULT_TTL,
            )
            .expect("profile"),
        ),
    )
}

fn direct() -> Strategy {
    Strategy::new(StrategyId::new("direct"), StrategyProfile::Direct)
}

fn sni_strategy() -> impl proptest::strategy::Strategy<Value = String> {
    proptest::collection::vec(0_u8..26, 1..12).prop_map(|bytes| {
        let label: String = bytes
            .into_iter()
            .map(|value| char::from(b'a' + value))
            .collect();
        format!("{label}.com")
    })
}

fn assert_valid_checksums(packet: &[u8]) {
    let expected_ip = ipv4_header_checksum(packet).expect("ipv4");
    assert_eq!(&packet[10..12], &expected_ip.to_be_bytes());
    let view = PacketView::parse(packet, &outbound_addr()).expect("output parses");
    if view.is_tcp() {
        let expected_tcp = tcp_checksum(packet).expect("tcp");
        let offset = usize::from(view.ipv4().header_len) + 16;
        assert_eq!(&packet[offset..offset + 2], &expected_tcp.to_be_bytes());
    }
}

proptest! {
    #[test]
    fn plans_are_deterministic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        for strategy in [direct(), tls_record_split(10), tcp_split(7), fake_tls()] {
            let first = strategy.apply_bytes(&bytes, &outbound_addr());
            let second = strategy.apply_bytes(&bytes, &outbound_addr());
            prop_assert_eq!(first, second);
        }
    }

    #[test]
    fn fail_open_never_creates_a_drop(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        for strategy in [direct(), tls_record_split(10), tcp_split(7), fake_tls()] {
            let plan = strategy.apply_bytes(&bytes, &outbound_addr());
            prop_assert!(!plan.outputs.is_empty());
            prop_assert_eq!(plan.original.bytes.as_slice(), bytes.as_slice());
            if plan.is_fail_open() {
                prop_assert_eq!(plan.outputs.len(), 1);
                prop_assert_eq!(plan.outputs[0].bytes.as_slice(), bytes.as_slice());
                prop_assert!(plan.fake_packets.is_empty());
            }
        }
    }

    #[test]
    fn repeated_application_is_idempotent(
        sni in sni_strategy(),
        split_at in 1_usize..180,
    ) {
        let payload = client_hello(&sni);
        let bytes = tcp_packet(&payload);
        let addr = outbound_addr();

        for strategy in [tls_record_split(split_at), tcp_split(split_at)] {
            let plan = strategy.apply_bytes(&bytes, &addr);
            if plan.outputs.len() == 2 {
                for output in &plan.outputs {
                    let view = PacketView::parse(&output.bytes, &output.address).expect("output");
                    let again = strategy.apply(&view);
                    prop_assert!(again.is_fail_open(), "split output must not be split again");
                }
            }
        }
    }

    #[test]
    fn fake_tls_is_stable_and_impostor_outputs_are_ignored(
        sni in sni_strategy(),
    ) {
        let payload = client_hello(&sni);
        let bytes = tcp_packet(&payload);
        let addr = outbound_addr();
        let strategy = fake_tls();

        let plan = strategy.apply_bytes(&bytes, &addr);
        prop_assert_eq!(plan.outputs.len(), 1);
        prop_assert_eq!(plan.outputs[0].bytes.as_slice(), bytes.as_slice());
        prop_assert_eq!(plan.fake_packets.len(), 1);

        let real = PacketView::parse(&plan.outputs[0].bytes, &plan.outputs[0].address).expect("real");
        let repeated = strategy.apply(&real);
        prop_assert_eq!(&repeated, &plan);

        let fake = PacketView::parse(
            &plan.fake_packets[0].bytes,
            &plan.fake_packets[0].address,
        ).expect("fake");
        prop_assert!(strategy.apply(&fake).is_fail_open());
    }

    #[test]
    fn checksums_are_recalculated(
        sni in sni_strategy(),
        split_at in 1_usize..=60,
        ttl in 1_u8..=8,
    ) {
        let payload = client_hello(&sni);
        let bytes = tcp_packet(&payload);
        let addr = outbound_addr();

        for strategy in [
            tls_record_split(split_at),
            tcp_split(split_at),
        ] {
            let plan = strategy.apply_bytes(&bytes, &addr);
            prop_assert_eq!(
                plan.outputs.len(),
                2,
                "split must produce two segments before checksums are checked"
            );
            for output in &plan.outputs {
                assert_valid_checksums(&output.bytes);
            }
            prop_assert!(plan.fake_packets.is_empty());
        }

        let fake_strategy = Strategy::new(
            StrategyId::new("fake_tls"),
            StrategyProfile::FakeTls(
                FakeTlsProfile::new(
                    DomainName::parse(&sni).expect("domain"),
                    ttl,
                )
                .expect("profile"),
            ),
        );
        let plan = fake_strategy.apply_bytes(&bytes, &addr);
        prop_assert_eq!(
            plan.fake_packets.len(),
            1,
            "fake TLS must produce one fake packet before checksums are checked"
        );
        for fake in &plan.fake_packets {
            assert_valid_checksums(&fake.bytes);
        }
    }

    #[test]
    fn transforms_preserve_the_original_payload(
        sni in sni_strategy(),
        split_at in 1_usize..180,
    ) {
        let payload = client_hello(&sni);
        let bytes = tcp_packet(&payload);
        let addr = outbound_addr();

        for strategy in [tls_record_split(split_at), tcp_split(split_at)] {
            let plan = strategy.apply_bytes(&bytes, &addr);
            if !plan.is_fail_open() {
                let mut joined = Vec::new();
                for output in &plan.outputs {
                    let view = PacketView::parse(&output.bytes, &output.address).expect("output");
                    joined.extend_from_slice(view.tcp_payload().expect("tcp payload"));
                }
                prop_assert_eq!(&joined, &payload);
                prop_assert_eq!(plan.seq_delta, 0);
            }
        }
    }

    #[test]
    fn desync_split_keeps_the_stream_consistent(
        sni in sni_strategy(),
        split_at in 1_usize..60,
        seqovl in 0_usize..=64,
        disorder in any::<bool>(),
    ) {
        let payload = client_hello(&sni);
        let bytes = tcp_packet(&payload);
        let addr = outbound_addr();
        let profile = TlsRecordSplitProfile::new(split_at)
            .expect("profile")
            .with_desync(disorder, seqovl)
            .expect("desync");
        let strategy = Strategy::new(
            StrategyId::new("tls_record_split"),
            StrategyProfile::TlsRecordSplit(profile),
        );

        let plan = strategy.apply_bytes(&bytes, &addr);
        if plan.is_fail_open() {
            return Ok(());
        }

        let mut assembled: Vec<Option<u8>> = vec![None; payload.len()];
        let mut segments = Vec::new();
        for output in &plan.outputs {
            assert_valid_checksums(&output.bytes);
            let view = PacketView::parse(&output.bytes, &addr).expect("output parses");
            let tcp = view.tcp().expect("tcp segment");
            let offset = usize::try_from(tcp.header.seq.wrapping_sub(SEQ)).expect("offset");
            let segment = view.tcp_payload().expect("tcp payload");
            prop_assert!(offset + segment.len() <= payload.len());
            for (index, byte) in segment.iter().enumerate() {
                match assembled[offset + index] {
                    Some(existing) => prop_assert_eq!(existing, *byte),
                    None => assembled[offset + index] = Some(*byte),
                }
            }
            segments.push((offset, segment.len()));
        }

        let reassembled: Vec<u8> = assembled
            .into_iter()
            .map(|byte| byte.expect("no gap in sequence order"))
            .collect();
        prop_assert_eq!(&reassembled, &payload);

        if segments.len() > 1 {
            let (first_start, _) = segments[0];
            let (last_start, _) = segments[segments.len() - 1];
            if first_start != last_start {
                if disorder {
                    prop_assert!(
                        first_start > last_start,
                        "disorder must reverse the send order"
                    );
                } else {
                    prop_assert!(first_start < last_start);
                }
            }
        }
    }
}
