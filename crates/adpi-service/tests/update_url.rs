//! Transport URL validation shared by asset checks and the HTTPS transport.
//!
//! The validator is pure: every case here runs without a socket, so the
//! production transport can reject a request before any WinHTTP handle exists.

use adpi_service::update::{validate_release_transport_url, LATEST_STABLE_RELEASE_URL};

const ASSET: &str =
    "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe";

#[test]
fn pinned_release_urls_are_accepted() {
    for url in [
        LATEST_STABLE_RELEASE_URL,
        ASSET,
        "https://objects.githubusercontent.com/github-production-release-asset/adpi-service.exe",
    ] {
        assert!(
            validate_release_transport_url(url).is_ok(),
            "expected {url} to be accepted"
        );
    }
}

#[test]
fn non_https_urls_are_rejected() {
    for url in [
        "http://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "http://objects.githubusercontent.com/github-production-release-asset/x",
        "HTTPS://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "ftp://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
    ] {
        assert!(
            validate_release_transport_url(url).is_err(),
            "expected {url} to be rejected"
        );
    }
}

#[test]
fn unknown_hosts_are_rejected() {
    for url in [
        "https://evil.example/adpi-service.exe",
        "https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/adpi-service.exe",
        "https://github.com.evil.example/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/1",
        "https://api.github.com/repos/evil/AdaptiveDPI/releases/latest",
        "https://objects.githubusercontent.com.evil.example/x",
    ] {
        assert!(
            validate_release_transport_url(url).is_err(),
            "expected {url} to be rejected"
        );
    }
}

#[test]
fn userinfo_ports_and_authority_tricks_are_rejected() {
    for url in [
        "https://user@github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://user:password@github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com:443/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com:8443/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com:80/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com:/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com@evil.example/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https:///RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://[::1]/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
    ] {
        assert!(
            validate_release_transport_url(url).is_err(),
            "expected {url} to be rejected"
        );
    }
}

#[test]
fn path_traps_are_rejected() {
    for url in [
        "https://github.com/evil/AdaptiveDPI/releases/download/v0.2.0/x",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/latest",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/../x",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/%2e%2e/x",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/./x",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x#fragment",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x?raw=1#f",
    ] {
        assert!(
            validate_release_transport_url(url).is_err(),
            "expected {url} to be rejected"
        );
    }
}

#[test]
fn control_characters_and_backslashes_are_rejected() {
    for url in [
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\\b.exe",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\nb.exe",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\tb.exe",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\u{0}b.exe",
    ] {
        let error = validate_release_transport_url(url).unwrap_err();
        assert!(!error.is_empty(), "reason must explain the rejection");
    }
}

#[test]
fn rejection_reasons_are_specific() {
    let error = validate_release_transport_url("https://evil.example/x").unwrap_err();
    assert!(error.contains("host"), "unexpected reason: {error}");
    let error = validate_release_transport_url("http://github.com/x").unwrap_err();
    assert!(error.contains("https"), "unexpected reason: {error}");
    let error = validate_release_transport_url(
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x#f",
    )
    .unwrap_err();
    assert!(error.contains("fragment"), "unexpected reason: {error}");
}
