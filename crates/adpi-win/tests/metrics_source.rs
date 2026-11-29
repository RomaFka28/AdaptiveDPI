//! Source guard for the local metrics module.
//!
//! The module must stay in-memory: no sockets, no HTTP client and no outgoing
//! telemetry flag. The previous test only asserted the constant it declared, so
//! it could not catch network code being added next to it.

const METRICS_SOURCE: &str = include_str!("../src/metrics.rs");

#[test]
fn metrics_module_contains_no_network_code() {
    for forbidden in [
        "TcpStream",
        "UdpSocket",
        "std::net",
        "reqwest",
        "hyper",
        "http://",
        "https://",
        "socket",
    ] {
        assert!(
            !METRICS_SOURCE.contains(forbidden),
            "metrics.rs must not contain {forbidden}"
        );
    }
}

#[test]
fn outgoing_telemetry_is_disabled_at_runtime() {
    // black_box не даёт clippy свернуть проверку константы в тавтологию.
    let enabled = std::hint::black_box(adpi_win::metrics::TELEMETRY_ENABLED);
    assert!(!enabled, "outgoing telemetry must stay disabled");
}
