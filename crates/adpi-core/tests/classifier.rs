//! Тесты классификации домена: TLS SNI, HTTP Host и кэш resolver.
//!
//! ClientHello и HTTP-запросы собираются в памяти. TLS не расшифровывается:
//! проверяется только открытая часть handshake, а настоящий трафик не
//! используется.

use std::net::{IpAddr, Ipv4Addr};

use adpi_core::{
    classify_by_ip, classify_payload, Classification, ClassificationEvidence, DomainMatch,
    DomainResolver, InMemoryResolver, HTTP_PORT, TLS_PORT,
};
use adpi_model::{DomainName, PacketAddr, PacketRecord};
use adpi_packet::{extract_http_host, extract_sni, HttpError, PacketView, TlsError};

/// Собирает ClientHello с расширением server_name.
fn client_hello(host: &str) -> Vec<u8> {
    client_hello_with(Some(host), &[])
}

/// Собирает ClientHello; при host = None расширения server_name нет, а
/// extra_extensions добавляются после него.
fn client_hello_with(host: Option<&str>, extra_extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let mut extensions = Vec::new();

    if let Some(host) = host {
        let mut server_name = Vec::new();
        server_name.push(0); // NameType host_name
        server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
        server_name.extend_from_slice(host.as_bytes());

        let mut server_name_list = Vec::new();
        server_name_list.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        server_name_list.extend_from_slice(&server_name);

        extensions.extend_from_slice(&0u16.to_be_bytes()); // extension_type server_name
        extensions.extend_from_slice(&(server_name_list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_list);
    }

    for (kind, data) in extra_extensions {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
    }

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    hello.extend_from_slice(&[0x42; 32]); // random
    hello.push(0); // пустой session id
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    hello.push(1);
    hello.push(0); // compression_methods = null
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = vec![1]; // client_hello
    handshake.extend_from_slice(&[
        (hello.len() >> 16) as u8,
        (hello.len() >> 8) as u8,
        hello.len() as u8,
    ]);
    handshake.extend_from_slice(&hello);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Собирает IPv4/TCP пакет без валидации контрольных сумм: парсер их не проверяет.
fn tcp_packet(dst_port: u16, payload: &[u8]) -> PacketRecord {
    let total_len = 20 + 20 + payload.len();
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&[192, 0, 2, 10]);
    bytes[16..20].copy_from_slice(&[198, 51, 100, 20]);
    bytes[20..22].copy_from_slice(&51_515u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = 0x18;
    bytes[40..].copy_from_slice(payload);
    PacketRecord::new(bytes, PacketAddr::outbound())
}

fn canonical(classification: &Classification) -> Option<&str> {
    classification.domain().map(DomainName::as_str)
}

#[test]
fn sni_is_extracted_without_decryption() {
    let hello = client_hello("Example.COM");

    assert_eq!(extract_sni(&hello), Ok("Example.COM"));

    let classification = classify_payload(TLS_PORT, &hello);
    assert_eq!(canonical(&classification), Some("example.com"));
    assert_eq!(classification.evidence, ClassificationEvidence::TlsSni);
    assert!(classification.domain.is_known());
    assert!(!classification.domain.is_unknown());
}

#[test]
fn sni_case_is_normalized_to_one_canonical_domain() {
    let upper = classify_payload(TLS_PORT, &client_hello("Example.COM"));
    let lower = classify_payload(TLS_PORT, &client_hello("example.com"));

    assert_eq!(upper, lower);
    assert_eq!(canonical(&upper), Some("example.com"));
}

#[test]
fn client_hello_without_server_name_is_unknown() {
    let hello = client_hello_with(None, &[(0x002b, &[0x03, 0x04])]);

    assert_eq!(extract_sni(&hello), Err(TlsError::NoServerName));

    let classification = classify_payload(TLS_PORT, &hello);
    assert_eq!(classification.domain, DomainMatch::Unknown);
    assert_eq!(classification.evidence, ClassificationEvidence::None);
}

#[test]
fn sni_is_found_among_other_extensions() {
    let hello = client_hello_with(
        Some("example.com"),
        &[
            (0x0010, b"\x00\x03\x02h2"),
            (0x000d, b"\x00\x04\x04\x03\x08\x04"),
        ],
    );

    assert_eq!(extract_sni(&hello), Ok("example.com"));
    assert_eq!(
        canonical(&classify_payload(TLS_PORT, &hello)),
        Some("example.com")
    );
}

#[test]
fn truncated_client_hello_is_incomplete_not_classified() {
    let hello = client_hello("example.com");

    for cut in [1, 5, 10, 20, hello.len() - 1] {
        let truncated = &hello[..cut];
        assert_eq!(
            extract_sni(truncated),
            Err(TlsError::Truncated),
            "cut at {cut}"
        );
        assert_eq!(
            classify_payload(TLS_PORT, truncated).domain,
            DomainMatch::Unknown,
            "cut at {cut}"
        );
    }
}

#[test]
fn non_tls_payload_is_not_a_handshake() {
    assert_eq!(
        extract_sni(b"GET / HTTP/1.1\r\n\r\n"),
        Err(TlsError::NotTls)
    );
    assert_eq!(
        extract_sni(b"\x15\x03\x01\x00\x02hi"),
        Err(TlsError::NotTls)
    );
    assert_eq!(
        classify_payload(TLS_PORT, b"plain text").domain,
        DomainMatch::Unknown
    );
}

#[test]
fn host_header_is_extracted() {
    let request =
        b"GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nhOsT: Example.COM\r\nAccept: */*\r\n\r\n";

    assert_eq!(extract_http_host(request), Ok("Example.COM"));

    let classification = classify_payload(HTTP_PORT, request);
    assert_eq!(canonical(&classification), Some("example.com"));
    assert_eq!(classification.evidence, ClassificationEvidence::HttpHost);
}

#[test]
fn host_header_port_and_trailing_dot_are_normalized() {
    let request = b"GET / HTTP/1.1\r\nHost: example.com.:8443\r\n\r\n";

    assert_eq!(extract_http_host(request), Ok("example.com."));
    assert_eq!(
        canonical(&classify_payload(HTTP_PORT, request)),
        Some("example.com")
    );
}

#[test]
fn absolute_uri_authority_wins_over_the_host_header() {
    let request = b"GET http://absolute.example/path?q=1 HTTP/1.1\r\nHost: header.example\r\n\r\n";

    assert_eq!(extract_http_host(request), Ok("absolute.example"));
    assert_eq!(
        canonical(&classify_payload(HTTP_PORT, request)),
        Some("absolute.example")
    );
}

#[test]
fn absolute_uri_scheme_and_port_are_normalized() {
    let request = b"GET HTTPS://Example.COM:443/x HTTP/1.1\r\nHost: ignored.example\r\n\r\n";

    assert_eq!(extract_http_host(request), Ok("Example.COM"));
    assert_eq!(
        canonical(&classify_payload(HTTP_PORT, request)),
        Some("example.com")
    );
}

#[test]
fn connect_authority_form_is_classified() {
    let request = b"CONNECT example.com:443 HTTP/1.1\r\n\r\n";

    assert_eq!(extract_http_host(request), Ok("example.com"));
    assert_eq!(
        canonical(&classify_payload(HTTP_PORT, request)),
        Some("example.com")
    );
}

#[test]
fn truncated_http_request_is_incomplete() {
    for partial in [
        b"GET".as_slice(),
        b"GET ".as_slice(),
        b"GET / HT".as_slice(),
        b"GET / HTTP/1.1\r\nHos".as_slice(),
    ] {
        assert_eq!(
            extract_http_host(partial),
            Err(HttpError::Truncated),
            "{partial:?}"
        );
        assert_eq!(
            classify_payload(HTTP_PORT, partial).domain,
            DomainMatch::Unknown
        );
    }
}

#[test]
fn complete_host_before_truncation_is_used() {
    let partial = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long: abc";

    assert_eq!(extract_http_host(partial), Ok("example.com"));
}

#[test]
fn non_http_payload_is_not_a_request() {
    assert_eq!(
        extract_http_host(b"\x16\x03\x01\x00\x05hello"),
        Err(HttpError::NotHttp)
    );
    assert_eq!(
        extract_http_host(b"get / HTTP/1.1\r\n\r\n"),
        Err(HttpError::NotHttp)
    );
    assert_eq!(
        extract_http_host(b"GET / XTP/1.1\r\n\r\n"),
        Err(HttpError::NotHttp)
    );
    assert_eq!(
        classify_payload(HTTP_PORT, b"\x00\x01\x02").domain,
        DomainMatch::Unknown
    );
}

#[test]
fn http_request_without_host_is_unknown() {
    assert_eq!(
        extract_http_host(b"GET / HTTP/1.1\r\n\r\n"),
        Err(HttpError::NoHost)
    );
    assert_eq!(
        classify_payload(HTTP_PORT, b"GET / HTTP/1.1\r\n\r\n").domain,
        DomainMatch::Unknown
    );
}

#[test]
fn ipv4_literal_host_is_not_a_domain() {
    let payload = b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n";
    assert!(!classify_payload(HTTP_PORT, payload).is_known());
}

#[test]
fn ip_literal_authority_forms_report_a_distinct_error() {
    for host in [
        "1.2.3.4.",
        "[::1]",
        "[2001:db8::1]:8443",
        "2001:db8::1",
        "::1",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            extract_http_host(request.as_bytes()),
            Err(HttpError::IpLiteral),
            "Host {host} must be reported as an IP literal"
        );
    }
}

#[test]
fn unknown_port_is_never_classified() {
    assert_eq!(
        classify_payload(8443, &client_hello("example.com")).domain,
        DomainMatch::Unknown
    );
    assert_eq!(
        classify_payload(8080, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").domain,
        DomainMatch::Unknown
    );
}

#[test]
fn invalid_host_name_fails_open_to_unknown() {
    let hello = client_hello("bad_host.example");

    assert_eq!(extract_sni(&hello), Ok("bad_host.example"));

    let classification = classify_payload(TLS_PORT, &hello);
    assert_eq!(classification.domain, DomainMatch::Unknown);
    assert_eq!(classification.evidence, ClassificationEvidence::None);
}

#[test]
fn classification_works_on_a_parsed_tcp_packet() {
    let hello = client_hello("example.com");
    let packet = tcp_packet(TLS_PORT, &hello);

    let view = PacketView::parse(&packet.bytes, &packet.addr).expect("synthetic packet parses");
    assert_eq!(view.flow_key().dst_port, TLS_PORT);
    let payload = view.tcp_payload().expect("ClientHello is TCP payload");

    assert_eq!(
        canonical(&classify_payload(view.flow_key().dst_port, payload)),
        Some("example.com")
    );
}

#[test]
fn resolver_answers_by_ip_for_cached_entries_only() {
    let cached = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let missing = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    let mut resolver = InMemoryResolver::new();
    assert!(resolver
        .insert(cached, DomainName::parse("Example.COM").unwrap())
        .is_none());
    assert_eq!(resolver.len(), 1);

    let dynamic: &dyn DomainResolver = &resolver;
    assert_eq!(
        dynamic.by_ip(cached).as_ref().map(DomainName::as_str),
        Some("example.com")
    );
    assert!(dynamic.by_ip(missing).is_none());

    let classification = classify_by_ip(dynamic, cached);
    assert_eq!(canonical(&classification), Some("example.com"));
    assert_eq!(
        classification.evidence,
        ClassificationEvidence::ResolverCache
    );

    assert_eq!(classify_by_ip(dynamic, missing), Classification::unknown());
    assert_eq!(
        resolver.remove(&cached).as_ref().map(DomainName::as_str),
        Some("example.com")
    );
    assert!(resolver.is_empty());
}

#[test]
fn evidence_labels_are_stable_for_audit_records() {
    assert_eq!(ClassificationEvidence::TlsSni.label(), "tls_sni");
    assert_eq!(
        ClassificationEvidence::TlsSniReassembled.label(),
        "tls_sni_reassembled"
    );
    assert_eq!(ClassificationEvidence::HttpHost.label(), "http_host");
    assert_eq!(
        ClassificationEvidence::HttpHostReassembled.label(),
        "http_host_reassembled"
    );
    assert_eq!(
        ClassificationEvidence::ResolverCache.label(),
        "resolver_cache"
    );
    assert_eq!(ClassificationEvidence::None.label(), "none");

    assert!(!ClassificationEvidence::TlsSni.is_reassembled());
    assert!(ClassificationEvidence::TlsSniReassembled.is_reassembled());
    assert!(ClassificationEvidence::HttpHostReassembled.is_reassembled());
    assert!(!ClassificationEvidence::ResolverCache.is_reassembled());
}

/// Детерминированный псевдослучайный поток без внешних крейтов.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        bytes.push((state >> 33) as u8);
    }
    bytes
}

#[test]
fn arbitrary_payloads_never_panic() {
    for len in 0..64 {
        for seed in 0..8 {
            let payload = pseudo_random_bytes(seed * 97 + len as u64, len);
            for port in [HTTP_PORT, TLS_PORT, 22, 0, u16::MAX] {
                let _ = classify_payload(port, &payload);
            }
            let _ = extract_sni(&payload);
            let _ = extract_http_host(&payload);
        }
    }

    // Префиксы, которые заводят парсеры глубже случайных байтов.
    for header in [
        b"\x16\x03\x01".as_slice(),
        b"GET http://".as_slice(),
        b"GET / HTTP/1.1\r\nHost: ".as_slice(),
    ] {
        for len in 0..64 {
            let mut payload = header.to_vec();
            payload.extend_from_slice(&pseudo_random_bytes(len as u64 + 1, len));
            let _ = extract_sni(&payload);
            let _ = extract_http_host(&payload);
        }
    }
}

#[test]
fn udp_proto_class_separates_stun_discord_raknet_quic_and_unknown() {
    use adpi_core::classify::{classify_udp_payload, UdpProtoClass};

    let mut discord = vec![0u8; 74];
    discord[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
    assert_eq!(
        classify_udp_payload(50_000, &discord),
        UdpProtoClass::DiscordIpDiscovery
    );
    assert!(UdpProtoClass::DiscordIpDiscovery.is_voice_discovery());
    assert!(UdpProtoClass::DiscordIpDiscovery.is_voice());

    let mut stun = vec![0u8; 20];
    stun[0..8].copy_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]);
    assert_eq!(classify_udp_payload(50_000, &stun), UdpProtoClass::Stun);
    assert!(UdpProtoClass::Stun.is_voice_discovery());
    assert!(UdpProtoClass::Stun.is_voice());

    let mut raknet = vec![0u8; 18];
    raknet[0] = 0x05;
    raknet[1..17].copy_from_slice(&[
        0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56,
        0x78,
    ]);
    assert_eq!(classify_udp_payload(50_100, &raknet), UdpProtoClass::RakNet);
    assert!(UdpProtoClass::RakNet.is_voice_discovery());
    assert!(!UdpProtoClass::RakNet.is_voice());

    let mut quic = vec![0u8; 1_200];
    quic[0] = 0xc3;
    quic[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
    assert_eq!(classify_udp_payload(443, &quic), UdpProtoClass::Quic);

    assert_eq!(
        classify_udp_payload(50_000, &[0x80, 0x78, 0x00, 0x01]),
        UdpProtoClass::Unknown
    );
}
