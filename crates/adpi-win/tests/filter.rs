//! Тесты узкого фильтра WinDivert.
//!
//! Фильтр строится только из `ServiceConfig`; тесты фиксируют точную строку,
//! чтобы расширение захвата нельзя было протащить незаметно. Один handle
//! ловит объединение исходящих DstPort и входящих SrcPort: входящие пакеты
//! нужны только как observer-свидетельство handshake.

use adpi_config::{QuicFakeConfig, ServiceConfig, VoiceFakeConfig};
use adpi_win::filter::{build_filter, build_legacy_filter};

const OUTBOUND_NARROW: &str = "(tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst)";

const DEFAULT_FILTER: &str = "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor";

const LEGACY_FILTER: &str = "ip and tcp and ((outbound and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor";

/// Enables the full opt-in, including a usable fake profile.
fn enable_quic(config: &mut ServiceConfig) {
    config.filter.udp = true;
    config.filter.quic = true;
    config.quic.enabled = true;
    config.quic.fake = Some(QuicFakeConfig {
        fake_host: "decoy.example.org".to_owned(),
        ttl: 3,
        repeats: 1,
    });
}

#[test]
fn default_config_builds_one_union_tcp_filter() {
    assert_eq!(build_filter(&ServiceConfig::default()), DEFAULT_FILTER);
}

#[test]
fn filter_is_a_direction_union_without_a_global_direction_predicate() {
    let filter = build_filter(&ServiceConfig::default());
    assert!(filter.contains("outbound and"), "{filter}");
    assert!(
        filter.contains("inbound and (tcp.SrcPort == 80"),
        "inbound ServerHello/RST capture is required: {filter}"
    );
    assert!(
        !filter.contains(" and outbound and !loopback"),
        "a global outbound predicate would hide inbound packets: {filter}"
    );
    assert!(
        filter.ends_with("!loopback and !impostor"),
        "exclusions must stay last: {filter}"
    );
}

#[test]
fn default_filter_excludes_loopback_impostor_and_udp() {
    let filter = build_filter(&ServiceConfig::default());
    assert!(filter.contains("!loopback"), "{filter}");
    assert!(filter.contains("!impostor"), "{filter}");
    assert!(!filter.to_lowercase().contains("udp"), "{filter}");
    assert!(!filter.contains("ipv6"), "{filter}");
    assert!(filter.starts_with("ip "), "{filter}");
}

#[test]
fn single_custom_port_replaces_the_mvp_ports() {
    let mut config = ServiceConfig::default();
    config.filter.ports = vec![8443];
    assert_eq!(
        build_filter(&config),
        "ip and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and tcp.DstPort == 8443) or (inbound and tcp.SrcPort == 8443)) and !loopback and !impostor"
    );
}

#[test]
fn duplicate_ports_are_listed_once() {
    let mut config = ServiceConfig::default();
    config.filter.ports = vec![443, 80, 443, 80];
    assert_eq!(build_filter(&config), DEFAULT_FILTER);
}

#[test]
fn empty_port_list_matches_nothing_instead_of_widening_tcp() {
    let mut config = ServiceConfig::default();
    config.filter.ports = Vec::new();
    let filter = build_filter(&config);
    assert!(
        filter.contains("ip and ipv6"),
        "empty ports must build a contradiction: {filter}"
    );
    assert!(
        !filter.contains("tcp"),
        "empty ports must not broaden the capture to every TCP port: {filter}"
    );
    assert!(filter.contains("!loopback"));
    assert!(filter.contains("!impostor"));
}

#[test]
fn empty_port_list_with_udp_never_adds_a_tcp_or_wide_udp_branch() {
    let mut config = ServiceConfig::default();
    config.filter.ports = Vec::new();
    enable_quic(&mut config);
    let filter = build_filter(&config);
    assert!(
        !filter.contains("tcp"),
        "an empty TCP port list must not add a tcp branch: {filter}"
    );
    assert!(
        filter.contains("udp.DstPort == 443"),
        "the UDP branch must stay port-bounded: {filter}"
    );
    assert!(filter.contains("ip and ipv6"), "{filter}");
}

#[test]
fn outbound_capture_skips_pure_acks_and_keeps_control_flags() {
    let filter = build_filter(&ServiceConfig::default());
    assert!(
        filter.contains(OUTBOUND_NARROW),
        "outbound must require payload, SYN, FIN or RST: {filter}"
    );
    assert!(
        !build_legacy_filter(&ServiceConfig::default()).contains("PayloadLength"),
        "the fallback filter must stay the pre-M7 wide predicate"
    );
}

#[test]
fn legacy_filter_is_the_pre_m7_string() {
    assert_eq!(
        build_legacy_filter(&ServiceConfig::default()),
        LEGACY_FILTER
    );
}

#[test]
fn udp_without_quic_adds_no_branch_at_all() {
    let mut config = ServiceConfig::default();
    config.filter.udp = true;
    let filter = build_filter(&config);
    assert!(
        !filter.contains("udp"),
        "a lone udp flag must not widen capture: {filter}"
    );
    assert_eq!(filter, DEFAULT_FILTER);
}

#[test]
fn enablement_requires_a_complete_fake_profile() {
    let mut config = ServiceConfig::default();
    config.filter.udp = true;
    config.filter.quic = true;
    config.quic.enabled = true;
    assert_eq!(
        build_filter(&config),
        DEFAULT_FILTER,
        "missing fake section"
    );

    let fake = |host: &str, ttl: u32, repeats: u32| QuicFakeConfig {
        fake_host: host.to_owned(),
        ttl,
        repeats,
    };
    config.quic.fake = Some(fake("decoy.example.org", 9, 1));
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "invalid ttl");
    config.quic.fake = Some(fake("decoy.example.org", 3, 0));
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "invalid repeats");
    config.quic.fake = Some(fake("not a domain", 3, 1));
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "invalid host");

    config.quic.fake = Some(fake("decoy.example.org", 3, 1));
    assert!(
        build_filter(&config).contains("udp.DstPort == 443"),
        "a complete profile enables the narrow branch"
    );
}

#[test]
fn udp_switches_without_the_opt_in_section_add_no_branch() {
    let mut config = ServiceConfig::default();
    config.filter.udp = true;
    config.filter.quic = true;
    assert_eq!(build_filter(&config), DEFAULT_FILTER);
}

#[test]
fn quic_without_udp_adds_no_branch_at_all() {
    let mut config = ServiceConfig::default();
    config.filter.quic = true;
    let filter = build_filter(&config);
    assert!(
        !filter.contains("udp"),
        "a lone quic flag must not widen capture: {filter}"
    );
    assert_eq!(filter, DEFAULT_FILTER);
}

#[test]
fn disabling_tcp_leaves_a_narrow_quic_only_branch() {
    let mut config = ServiceConfig::default();
    config.filter.tcp = false;
    enable_quic(&mut config);
    assert_eq!(
        build_filter(&config),
        "ip and udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and outbound and !loopback and !impostor"
    );
}

#[test]
fn quic_branch_is_outbound_udp_on_443_with_a_payload_floor() {
    let mut config = ServiceConfig::default();
    enable_quic(&mut config);
    assert_eq!(
        build_filter(&config),
        "ip and ((tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443)))) or (udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and outbound)) and !loopback and !impostor"
    );
}

#[test]
fn disabling_all_transports_matches_nothing() {
    let mut config = ServiceConfig::default();
    config.filter.tcp = false;
    config.filter.udp = false;
    config.filter.quic = false;
    let filter = build_filter(&config);
    assert!(
        filter.contains("ip and ipv6"),
        "degenerate filter widens capture: {filter}"
    );
    assert!(filter.contains("!loopback"));
    assert!(filter.contains("!impostor"));
}

#[test]
fn disabling_both_address_families_matches_nothing() {
    let mut config = ServiceConfig::default();
    config.filter.ipv4 = false;
    config.filter.ipv6 = false;
    let filter = build_filter(&config);
    assert!(
        filter.contains("ip and ipv6"),
        "degenerate filter widens capture: {filter}"
    );
    assert!(
        filter.contains("tcp.DstPort == 80"),
        "transport clause is kept: {filter}"
    );
    assert!(
        filter.contains("tcp.SrcPort == 80"),
        "inbound observer clause is kept: {filter}"
    );
}

#[test]
fn ipv6_is_added_only_when_enabled() {
    let mut config = ServiceConfig::default();
    config.filter.ipv6 = true;
    assert_eq!(
        build_filter(&config),
        "(ip or ipv6) and tcp and ((outbound and (tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst) and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443))) and !loopback and !impostor"
    );
}

#[test]
fn filter_has_no_interior_nul() {
    let filter = build_filter(&ServiceConfig::default());
    assert!(!filter.contains('\0'));
    assert!(std::ffi::CString::new(filter).is_ok());
}

#[test]
fn a_complete_voice_profile_adds_only_the_voice_ranges() {
    let mut config = ServiceConfig::default();
    config.filter.udp = true;
    config.voice.enabled = true;
    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 3,
        repeats: 6,
        ..VoiceFakeConfig::default()
    });

    let filter = build_filter(&config);
    assert!(filter.contains("udp.DstPort >= 19294"), "{filter}");
    assert!(filter.contains("udp.DstPort <= 19344"), "{filter}");
    assert!(filter.contains("udp.DstPort >= 49152"), "{filter}");
    assert!(filter.contains("udp.DstPort <= 65535"), "{filter}");
    assert!(filter.contains("outbound"), "{filter}");
    assert!(
        !filter.contains("udp.PayloadLength"),
        "voice must not reuse the 1200-byte QUIC clause: {filter}"
    );
}

#[test]
fn voice_enablement_requires_udp_and_a_valid_fake() {
    let mut config = ServiceConfig::default();
    config.voice.enabled = true;
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "udp is off");

    config.filter.udp = true;
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "missing fake");

    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 256,
        repeats: 6,
        ..VoiceFakeConfig::default()
    });
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "invalid ttl");

    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 3,
        repeats: 9,
        ..VoiceFakeConfig::default()
    });
    assert_eq!(build_filter(&config), DEFAULT_FILTER, "invalid repeats");

    // ttl = 0 keeps the captured TTL and must enable capture, not disable it;
    // the old 1..=8 check silently turned the whole voice branch off.
    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 0,
        repeats: 6,
        ..VoiceFakeConfig::default()
    });
    assert!(
        build_filter(&config).contains("19294"),
        "ttl 0 must still enable voice capture"
    );
    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 255,
        repeats: 6,
        ..VoiceFakeConfig::default()
    });
    assert!(
        build_filter(&config).contains("19294"),
        "ttl 255 is the upper boundary"
    );
    config.voice.fake = Some(VoiceFakeConfig {
        ttl: 3,
        repeats: 6,
        ..VoiceFakeConfig::default()
    });
    assert!(build_filter(&config).contains("19294"));
}
