//! IPv6 TCP `ReplayScenario` integration tests for `adpi-core`.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::time::Duration;

use adpi_core::decision::UdpSilenceConfig;
use adpi_core::pipeline::{
    Pipeline, PipelineConfig, PipelineStep, METRIC_FAIL_OPEN_REASSEMBLED,
    METRIC_UDP_SILENCE_ICMP_SENT,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::rules::RuleCandidates;
use adpi_core::testing::{
    FakeClock, FakeMetrics, FakePacketSink, FakePacketSource, ReplayScenario,
};
use adpi_core::traits::Controller;
use adpi_core::{QuicAction, QuicPipelineConfig};
use adpi_model::{Decision, DomainName, FlowKey, PacketAddr, PacketRecord, StrategyId};
use adpi_packet::{
    extract_sni, fix_tcp_checksum, ipv6_udp_checksum, tcp_checksum, PacketView, IPPROTO_TCP,
    IPPROTO_UDP, IPV6_HEADER_LEN,
};
use adpi_strategies::quic_fake::{fake_initial, QuicFakeProfile};
use adpi_strategies::{Strategy, StrategyProfile, TlsRecordSplitProfile};

struct ApplyController {
    strategy_id: StrategyId,
}

impl ApplyController {
    fn apply(id: &str) -> Self {
        Self {
            strategy_id: StrategyId::new(id),
        }
    }
}

impl Controller for ApplyController {
    fn decide(&self, _flow: &FlowKey, domain: Option<&DomainName>) -> Decision {
        if domain.is_some() {
            Decision::Apply(self.strategy_id.clone())
        } else {
            Decision::Direct
        }
    }

    fn observe(&self, _event: &adpi_model::AuditEvent) {}
}

const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
const DST_V6: Ipv6Addr = Ipv6Addr::new(
    0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
);
const HTTPS_PORT: u16 = 443;

fn ipv6_tcp_record(seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&51515u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&HTTPS_PORT.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let payload_len = u16::try_from(tcp.len()).expect("payload len");
    let mut bytes = Vec::with_capacity(IPV6_HEADER_LEN + tcp.len());
    bytes.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    bytes.extend_from_slice(&payload_len.to_be_bytes());
    bytes.push(IPPROTO_TCP);
    bytes.push(64);
    bytes.extend_from_slice(&SRC_V6.octets());
    bytes.extend_from_slice(&DST_V6.octets());
    bytes.extend_from_slice(&tcp);
    fix_tcp_checksum(&mut bytes).expect("ipv6 tcp checksum");

    PacketRecord::new(bytes, PacketAddr::outbound().with_ipv6(true))
}

fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut sni_ext = Vec::with_capacity(5 + name.len());
    let list_len = u16::try_from(3 + name.len()).expect("sni list len");
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    let name_len = u16::try_from(name.len()).expect("sni name len");
    sni_ext.extend_from_slice(&name_len.to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut exts = Vec::with_capacity(4 + sni_ext.len());
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&u16::try_from(sni_ext.len()).expect("ext len").to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    body.extend_from_slice(&u16::try_from(exts.len()).expect("exts len").to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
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

#[test]
fn replay_ipv6_classifies_sni_and_applies_tls_record_split() {
    let hello = client_hello("example.com");
    assert_eq!(extract_sni(&hello), Ok("example.com"));

    let syn = ipv6_tcp_record(100, 0x02, b"");
    let ch = ipv6_tcp_record(101, 0x18, &hello);
    let scenario = ReplayScenario::new(vec![syn, ch]);

    let strategy = Strategy::new(
        StrategyId::new("ipv6_tls_split"),
        StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::new(2).expect("valid split")),
    );

    let metrics = FakeMetrics::new();
    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(scenario.packets),
        FakePacketSink::new(),
        FakeClock::new(),
        metrics.clone(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplyController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("step ok") != PipelineStep::Shutdown {}

    assert_eq!(metrics.counter(METRIC_FAIL_OPEN_REASSEMBLED), 0);
    let sent = pipeline.sink().sent();
    assert_eq!(sent.len(), 3, "SYN + 2 split IPv6 ClientHello segments");

    let mut reassembled = Vec::new();
    for pkt in &sent[1..] {
        let view = PacketView::parse(pkt.bytes(), &pkt.addr).expect("valid ipv6 output");
        assert!(view.is_ipv6());
        let stored = u16::from_be_bytes([
            pkt.bytes()[IPV6_HEADER_LEN + 16],
            pkt.bytes()[IPV6_HEADER_LEN + 17],
        ]);
        assert_eq!(tcp_checksum(pkt.bytes()), Ok(stored));
        reassembled.extend_from_slice(view.tcp_payload().expect("tcp payload"));
    }
    assert_eq!(reassembled, hello);
}

#[test]
fn replay_ipv6_degrades_safely_when_no_sni_for_ipv4_cidr_path() {
    let syn = ipv6_tcp_record(1, 0x02, b"");
    // Non-TLS payload triggers the unknown-domain / IPv4-CIDR fallback path.
    let data = ipv6_tcp_record(2, 0x18, b"non-tls-bytes");
    let scenario = ReplayScenario::new(vec![syn, data.clone()]);

    let strategy = Strategy::new(
        StrategyId::new("ipv6_tls_split"),
        StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::new(2).expect("valid split")),
    );

    let mut pipeline = Pipeline::new(
        PipelineConfig {
            strategies: vec![strategy.clone()].into(),
            ..PipelineConfig::default()
        },
        FakePacketSource::new(scenario.packets),
        FakePacketSink::new(),
        FakeClock::new(),
        FakeMetrics::new(),
        InMemoryResolver::new(),
    )
    .with_controller(ApplyController::apply(strategy.id.as_str()));

    while pipeline.run_next().expect("step ok") != PipelineStep::Shutdown {}

    let sent = pipeline.sink().sent();
    assert_eq!(
        sent.len(),
        2,
        "original SYN and data forwarded without panic"
    );
    assert_eq!(sent[1].bytes(), data.bytes());
}

fn ipv6_udp_quic_initial_record(sni: &str) -> PacketRecord {
    // Build a valid IPv4 placeholder UDP:443 packet solely to reuse `fake_initial`
    // for generating a well-formed QUIC Initial payload carrying `sni`.
    let mut ipv4 = vec![0u8; 20 + 8 + 1200];
    ipv4[0] = 0x45;
    let ipv4_len = u16::try_from(ipv4.len()).expect("ipv4 len");
    ipv4[2..4].copy_from_slice(&ipv4_len.to_be_bytes());
    ipv4[8] = 64;
    ipv4[9] = IPPROTO_UDP;
    ipv4[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ipv4[16..20].copy_from_slice(&[198, 51, 100, 1]);
    ipv4[20..22].copy_from_slice(&51515u16.to_be_bytes());
    ipv4[22..24].copy_from_slice(&HTTPS_PORT.to_be_bytes());
    let udp_len = u16::try_from(8 + 1200).expect("udp len");
    ipv4[24..26].copy_from_slice(&udp_len.to_be_bytes());
    let v4_addr = PacketAddr::outbound();
    let v4_view = PacketView::parse(&ipv4, &v4_addr).expect("placeholder ipv4 udp");
    let profile = QuicFakeProfile::new(DomainName::parse(sni).expect("domain"), 3, 1)
        .expect("valid quic fake profile");
    let fakes = fake_initial(&v4_view, &profile);
    assert_eq!(fakes.len(), 1);
    let quic_payload = PacketView::parse(&fakes[0].bytes, &v4_addr)
        .expect("fake quic initial parses")
        .payload()
        .to_vec();

    let mut udp = vec![0u8; 8 + quic_payload.len()];
    udp[0..2].copy_from_slice(&51515u16.to_be_bytes());
    udp[2..4].copy_from_slice(&HTTPS_PORT.to_be_bytes());
    let v6_udp_len = u16::try_from(udp.len()).expect("v6 udp len");
    udp[4..6].copy_from_slice(&v6_udp_len.to_be_bytes());
    udp[8..].copy_from_slice(&quic_payload);
    let checksum = ipv6_udp_checksum(SRC_V6, DST_V6, &udp).expect("ipv6 udp checksum");
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    let mut bytes = Vec::with_capacity(IPV6_HEADER_LEN + udp.len());
    bytes.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    bytes.extend_from_slice(&v6_udp_len.to_be_bytes());
    bytes.push(IPPROTO_UDP);
    bytes.push(64);
    bytes.extend_from_slice(&SRC_V6.octets());
    bytes.extend_from_slice(&DST_V6.octets());
    bytes.extend_from_slice(&udp);

    PacketRecord::new(bytes, PacketAddr::outbound().with_ipv6(true))
}

#[test]
fn replay_ipv6_udp_443_forwards_fail_open_under_icmp_unreachable_and_drop() {
    for action in [QuicAction::IcmpUnreachable, QuicAction::Drop] {
        let mut exact = BTreeMap::new();
        exact.insert(
            DomainName::parse("youtube.com").expect("domain"),
            vec![StrategyId::new("direct")],
        );
        let pkt = ipv6_udp_quic_initial_record("youtube.com");
        let metrics = FakeMetrics::new();
        let mut pipeline = Pipeline::new(
            PipelineConfig {
                quic: Some(QuicPipelineConfig {
                    action,
                    fake: None,
                    allowlist: RuleCandidates::from_exact(exact),
                    fragment_bytes: 0,
                    voice: None,
                    udplen_increment: None,
                }),
                ..PipelineConfig::default()
            },
            FakePacketSource::new(vec![pkt.clone()]),
            FakePacketSink::new(),
            FakeClock::new(),
            metrics.clone(),
            InMemoryResolver::new(),
        )
        .with_udp_silence(UdpSilenceConfig {
            threshold: Duration::ZERO,
            min_outbound_packets: 1,
            cooldown: Duration::from_secs(5),
            max_icmp_per_flow: 1,
        });

        let step = pipeline.run_next().expect("ipv6 udp step ok");
        assert_eq!(
            step,
            PipelineStep::Forwarded(pkt.clone()),
            "IPv6 UDP:443 must forward fail-open under {action:?}"
        );
        #[cfg(debug_assertions)]
        assert_eq!(pipeline.udp_silence_flow_count(), 0);
        assert_eq!(metrics.counter(METRIC_UDP_SILENCE_ICMP_SENT), 0);
        let sent = pipeline.sink().sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].bytes(), pkt.bytes());
    }
}
