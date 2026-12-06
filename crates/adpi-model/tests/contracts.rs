//! Behavioural contract tests for identifiers, flow keys and wire formats.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use adpi_model::{
    AuditCategory, AuditEvent, ConfigVersion, Decision, DomainError, DomainName, FlowKey,
    PacketAddr, PacketDirection, PacketRecord, Protocol, StrategyId,
};

fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn flow() -> FlowKey {
    FlowKey::new(
        ip(10, 0, 0, 1),
        ip(93, 184, 216, 34),
        51_515,
        443,
        Protocol::Tcp,
    )
}

#[test]
fn strategy_id_round_trips_as_plain_json_string() {
    let id = StrategyId::new("tcp_split");

    assert_eq!(serde_json::to_string(&id).unwrap(), "\"tcp_split\"");
    assert_eq!(
        serde_json::from_str::<StrategyId>("\"tcp_split\"").unwrap(),
        id
    );
    assert_eq!(id.as_str(), "tcp_split");
    assert_eq!(id.to_string(), "tcp_split");
    assert_eq!(StrategyId::from("tcp_split"), id);
}

#[test]
fn config_version_round_trips_as_json_number() {
    let version = ConfigVersion::new(7);

    assert_eq!(serde_json::to_string(&version).unwrap(), "7");
    assert_eq!(serde_json::from_str::<ConfigVersion>("7").unwrap(), version);
    assert!(serde_json::from_str::<ConfigVersion>("\"7\"").is_err());
    assert_eq!(version.get(), 7);
    assert_ne!(version, ConfigVersion::new(8));
}

#[test]
fn domain_name_normalizes_case_and_trailing_dot() {
    let dotted = DomainName::parse("Example.COM.").unwrap();
    let plain = DomainName::parse("example.com").unwrap();

    assert_eq!(dotted, plain);
    assert_eq!(dotted.as_str(), "example.com");
    assert_eq!(serde_json::to_string(&dotted).unwrap(), "\"example.com\"");
    assert_eq!(
        serde_json::from_str::<DomainName>("\"Example.COM.\"").unwrap(),
        plain
    );
}

#[test]
fn equal_domains_hash_equally() {
    let mut seen = HashSet::new();
    seen.insert(DomainName::parse("Example.com").unwrap());

    assert!(seen.contains(&DomainName::parse("example.COM.").unwrap()));
    assert!(!seen.contains(&DomainName::parse("www.example.com").unwrap()));
}

#[test]
fn domain_name_rejects_invalid_hosts() {
    assert_eq!(DomainName::parse(""), Err(DomainError::Empty));
    assert_eq!(DomainName::parse("."), Err(DomainError::Empty));
    assert_eq!(
        DomainName::parse("example..com"),
        Err(DomainError::InvalidLabel)
    );
    assert_eq!(
        DomainName::parse("-example.com"),
        Err(DomainError::InvalidLabel)
    );
    assert_eq!(
        DomainName::parse("example-.com"),
        Err(DomainError::InvalidLabel)
    );
    assert_eq!(
        DomainName::parse("exa mple.com"),
        Err(DomainError::InvalidLabel)
    );
    assert_eq!(DomainName::parse("пример.рф"), Err(DomainError::NonAscii));

    let long_label = "a".repeat(64);
    assert_eq!(
        DomainName::parse(&long_label),
        Err(DomainError::InvalidLabel)
    );

    let long_name = std::iter::repeat_n("a".repeat(63), 4)
        .collect::<Vec<_>>()
        .join(".");
    assert_eq!(DomainName::parse(&long_name), Err(DomainError::TooLong));
}

#[test]
fn flow_key_equality_and_distinction_are_structural() {
    let base = flow();

    assert_eq!(base, flow());
    assert_ne!(
        base,
        FlowKey::new(
            ip(10, 0, 0, 1),
            ip(93, 184, 216, 34),
            51_516,
            443,
            Protocol::Tcp
        )
    );
    assert_ne!(
        base,
        FlowKey::new(
            ip(10, 0, 0, 1),
            ip(93, 184, 216, 34),
            51_515,
            80,
            Protocol::Tcp
        )
    );
    assert_ne!(
        base,
        FlowKey::new(
            ip(10, 0, 0, 1),
            ip(93, 184, 216, 34),
            51_515,
            443,
            Protocol::Udp
        )
    );
    assert_ne!(
        base,
        FlowKey::new(
            ip(93, 184, 216, 34),
            ip(10, 0, 0, 1),
            443,
            51_515,
            Protocol::Tcp
        )
    );

    let reversed = base.reversed();
    assert_eq!(reversed.src_ip, base.dst_ip);
    assert_eq!(reversed.dst_ip, base.src_ip);
    assert_eq!(reversed.src_port, base.dst_port);
    assert_eq!(reversed.dst_port, base.src_port);
    assert_eq!(reversed.reversed(), base);
    assert_ne!(reversed, base);
}

#[test]
fn flow_key_is_usable_in_hash_sets() {
    let mut flows = HashSet::new();
    flows.insert(flow());

    assert!(flows.contains(&flow()));
    assert!(!flows.contains(&FlowKey::new(
        ip(10, 0, 0, 1),
        ip(93, 184, 216, 34),
        51_515,
        80,
        Protocol::Tcp
    )));
}

#[test]
fn flow_key_serialization_preserves_every_field() {
    let value = serde_json::to_value(flow()).unwrap();

    assert_eq!(value["src_ip"], "10.0.0.1");
    assert_eq!(value["dst_ip"], "93.184.216.34");
    assert_eq!(value["src_port"], 51_515);
    assert_eq!(value["dst_port"], 443);
    assert_eq!(value["protocol"], "tcp");
    assert_eq!(serde_json::from_value::<FlowKey>(value).unwrap(), flow());
}

#[test]
fn decision_wire_format_is_stable() {
    let cases = [
        (Decision::Direct, r#"{"decision":"direct"}"#),
        (
            Decision::Apply(StrategyId::new("tcp_split")),
            r#"{"decision":"apply","value":"tcp_split"}"#,
        ),
        (
            Decision::Probe(StrategyId::new("tls_record_split")),
            r#"{"decision":"probe","value":"tls_record_split"}"#,
        ),
        (
            Decision::Quarantine(Duration::from_secs(60)),
            r#"{"decision":"quarantine","value":{"secs":60,"nanos":0}}"#,
        ),
    ];

    for (decision, json) in cases {
        assert_eq!(serde_json::to_string(&decision).unwrap(), json);
        assert_eq!(serde_json::from_str::<Decision>(json).unwrap(), decision);
    }
}

#[test]
fn audit_event_round_trips_with_and_without_context() {
    let domain = DomainName::parse("example.com").unwrap();
    let event = AuditEvent::new(1_700_000_000_000, AuditCategory::Decision)
        .with_flow(flow())
        .with_domain(domain.clone())
        .with_strategy(StrategyId::new("tcp_split"))
        .with_reason("candidate beat current strategy by hysteresis");

    let value = serde_json::to_value(&event).unwrap();
    assert_eq!(value["category"], "decision");
    assert_eq!(value["domain"], "example.com");
    assert_eq!(value["strategy"], "tcp_split");
    assert_eq!(
        value["reason"],
        "candidate beat current strategy by hysteresis"
    );
    assert_eq!(serde_json::from_value::<AuditEvent>(value).unwrap(), event);

    let bare = AuditEvent::new(1, AuditCategory::Fault);
    let value = serde_json::to_value(bare.clone()).unwrap();
    assert!(value["flow"].is_null());
    assert!(value["domain"].is_null());
    assert!(value["strategy"].is_null());
    assert!(value["reason"].is_null());
    assert_eq!(serde_json::from_value::<AuditEvent>(value).unwrap(), bare);
}

#[test]
fn packet_addr_defaults_are_conservative() {
    let addr = PacketAddr::outbound();

    assert_eq!(addr.direction, PacketDirection::Outbound);
    assert!(!addr.loopback);
    assert!(!addr.impostor);
    assert_eq!(addr.if_idx, 0);
    assert_eq!(addr.sub_if_idx, 0);
    assert_eq!(addr.timestamp, 0);
    assert!(!addr.ipv6);
    assert!(!addr.ip_checksum);
    assert!(!addr.tcp_checksum);
    assert!(!addr.udp_checksum);
    assert!(!addr.preserve_tcp_checksum);

    assert!(PacketAddr::inbound().with_ipv6(true).ipv6);
}

#[test]
fn packet_addr_and_record_keep_full_capture_metadata() {
    let addr = PacketAddr::outbound()
        .with_impostor(true)
        .with_if_idx(12)
        .with_sub_if_idx(3)
        .with_timestamp(1_700_000_000_000_000)
        .with_ip_checksum(true)
        .with_tcp_checksum(true);

    assert_eq!(addr.direction, PacketDirection::Outbound);
    assert!(!addr.loopback);
    assert!(addr.impostor);
    assert_eq!(addr.if_idx, 12);
    assert_eq!(addr.sub_if_idx, 3);
    assert_eq!(addr.timestamp, 1_700_000_000_000_000);
    assert!(!addr.ipv6);
    assert!(addr.ip_checksum);
    assert!(addr.tcp_checksum);
    assert!(!addr.udp_checksum);

    let value = serde_json::to_value(addr).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "direction": "outbound",
            "loopback": false,
            "impostor": true,
            "if_idx": 12,
            "sub_if_idx": 3,
            "timestamp": 1_700_000_000_000_000_i64,
            "ipv6": false,
            "ip_checksum": true,
            "tcp_checksum": true,
            "udp_checksum": false,
            "preserve_tcp_checksum": false
        })
    );
    assert_eq!(serde_json::from_value::<PacketAddr>(value).unwrap(), addr);

    let legacy = serde_json::json!({
        "direction": "outbound",
        "loopback": false,
        "impostor": false,
        "if_idx": 0,
        "sub_if_idx": 0,
        "timestamp": 0,
        "ipv6": false,
        "ip_checksum": false,
        "tcp_checksum": false,
        "udp_checksum": false
    });
    assert!(
        !serde_json::from_value::<PacketAddr>(legacy)
            .expect("older payloads stay readable")
            .preserve_tcp_checksum,
        "an absent directive must default to off"
    );

    let record = PacketRecord::new(vec![0x45, 0x00, 0x00, 0x14], addr);
    assert_eq!(record.len(), 4);
    assert_eq!(record.addr, addr);
    assert_eq!(&record.bytes[..2], &[0x45, 0x00]);
}
