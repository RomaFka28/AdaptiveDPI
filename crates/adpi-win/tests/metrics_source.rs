//! Source guard for the local metrics module.
//!
//! The module must stay in-memory: no sockets, no HTTP client and no outgoing
//! telemetry flag. The guard also rejects aliased network imports and helper
//! modules, so network code cannot be hidden behind a rename or a sibling
//! module.

const METRICS_SOURCE: &str = include_str!("../src/metrics.rs");

const FORBIDDEN_IMPORT_TOKENS: &[&str] = &[
    "std::net",
    "net::",
    "socket",
    "tcp",
    "udp",
    "http",
    "hyper",
    "reqwest",
    "tokio",
    "mio",
    "curl",
    "ureq",
    "winapi",
    "windows_sys",
    "ws2_32",
];

const FORBIDDEN_API_TOKENS: &[&str] = &[
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "SocketAddr",
    "ToSocketAddrs",
    "recv_from",
    "send_to",
    "connect(",
    "WSAStartup",
    "getaddrinfo",
    "thread::spawn",
];

fn production_source() -> &'static str {
    METRICS_SOURCE
        .split("#[cfg(test)]")
        .next()
        .expect("metrics source is not empty")
}

fn use_statements(source: &str) -> impl Iterator<Item = &str> {
    source
        .lines()
        .filter(|line| line.trim_start().starts_with("use "))
}

fn has_forbidden_network_import(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    FORBIDDEN_IMPORT_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

#[test]
fn metrics_module_contains_no_network_code() {
    let source = production_source();
    for forbidden in FORBIDDEN_API_TOKENS {
        assert!(
            !source.contains(forbidden),
            "metrics.rs must not contain {forbidden}"
        );
    }
}

#[test]
fn metrics_module_imports_no_network_module_even_through_an_alias() {
    for line in use_statements(production_source()) {
        assert!(
            !has_forbidden_network_import(line),
            "metrics.rs imports a network module: {line}"
        );
    }
}

#[test]
fn metrics_module_cannot_pull_in_a_helper_module() {
    let source = production_source();
    for forbidden in ["mod ", "include!", "extern crate", "crate::", "adpi_win::"] {
        assert!(
            !source.contains(forbidden),
            "metrics.rs must not contain {forbidden}"
        );
    }
}

#[test]
fn the_guard_detects_aliased_network_imports() {
    assert!(has_forbidden_network_import(
        "use std::net::TcpStream as Net;"
    ));
    assert!(has_forbidden_network_import("use std::net as n;"));
    assert!(has_forbidden_network_import("use reqwest::Client as C;"));
    assert!(!has_forbidden_network_import("use std::sync::Mutex;"));
    assert!(!has_forbidden_network_import("use adpi_core::Metrics;"));
}

#[test]
fn outgoing_telemetry_is_disabled_at_runtime() {
    // black_box не даёт clippy свернуть проверку константы в тавтологию.
    let enabled = std::hint::black_box(adpi_win::metrics::TELEMETRY_ENABLED);
    assert!(!enabled, "outgoing telemetry must stay disabled");
}
