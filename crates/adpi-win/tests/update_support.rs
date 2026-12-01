//! Windows update support: CNG P-256 verification and bounded HTTPS GET.
//!
//! The known-answer vector was generated once with the OS CNG provider
//! (see evidence/task16-prep-keygen.ps1); only the public point, the message
//! and one signature are embedded here. No private key, network request or
//! service call is involved.

#![cfg(windows)]

use adpi_win::update_support::{https_get, verify_p256_sha256_hex, UpdateSupportError};

/// Message signed by the verifier vector key.
const VECTOR_MESSAGE: &[u8] = b"AdaptiveDPI release attestation v1 test vector\n";
/// Uncompressed SEC1 P-256 point of the verifier vector key.
const VECTOR_PUBLIC_KEY: &str = "04de468f917a32c440ac075fca2aac2ca9a0b7ccaf6c06ff6201d3236530f8142821c526ac9fe892c19636d5c7c4e35cd8680bf71576b46f01066dedf0f2e16567";
/// Raw R || S signature over VECTOR_MESSAGE.
const VECTOR_SIGNATURE: &str = "9a852123ddaa6ccb45053ee1cb73d22f42193d97ba82c48f188e3ce5703179aed22f44abf359113209d285e4a552204b9dfe57180d820d3fa07c89df85c2bb7e";
/// Second, independent public point that did not sign VECTOR_MESSAGE.
const OTHER_PUBLIC_KEY: &str = "0408f4aebf6b4b403cc1f1d4e898cd09ce85733b9186456ce36970868baf7b91f01fb05d058e509cb22de362e161a4519a1e89716745a391465043381bda80a0b9";

fn assert_signature_rejected(result: Result<(), UpdateSupportError>) {
    match result {
        Err(UpdateSupportError::SignatureRejected) => {}
        other => panic!("expected SignatureRejected, got {other:?}"),
    }
}

#[test]
fn known_answer_signature_verifies() {
    verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, VECTOR_PUBLIC_KEY).unwrap();
}

#[test]
fn hex_input_is_case_insensitive() {
    verify_p256_sha256_hex(
        VECTOR_MESSAGE,
        &VECTOR_SIGNATURE.to_uppercase(),
        &VECTOR_PUBLIC_KEY.to_uppercase(),
    )
    .unwrap();
}

#[test]
fn wrong_message_is_rejected() {
    assert_signature_rejected(verify_p256_sha256_hex(
        b"AdaptiveDPI release attestation v1 test vectoR\n",
        VECTOR_SIGNATURE,
        VECTOR_PUBLIC_KEY,
    ));
}

#[test]
fn wrong_signature_is_rejected() {
    let mut tampered = VECTOR_SIGNATURE.to_owned();
    tampered.replace_range(0..2, "00");
    assert_signature_rejected(verify_p256_sha256_hex(
        VECTOR_MESSAGE,
        &tampered,
        VECTOR_PUBLIC_KEY,
    ));
}

#[test]
fn wrong_key_is_rejected() {
    assert_signature_rejected(verify_p256_sha256_hex(
        VECTOR_MESSAGE,
        VECTOR_SIGNATURE,
        OTHER_PUBLIC_KEY,
    ));
}

#[test]
fn malformed_hex_is_rejected_before_any_crypto_call() {
    for signature in ["zz", "", "9a8521", &VECTOR_SIGNATURE[..126]] {
        assert!(
            matches!(
                verify_p256_sha256_hex(VECTOR_MESSAGE, signature, VECTOR_PUBLIC_KEY),
                Err(UpdateSupportError::InvalidSignatureHex(_)
                    | UpdateSupportError::InvalidSignatureLength { .. })
            ),
            "signature {signature:?} must be refused"
        );
    }
    for key in ["", "04de", "zz00"] {
        assert!(
            matches!(
                verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, key),
                Err(UpdateSupportError::InvalidPublicKeyHex(_)
                    | UpdateSupportError::InvalidPublicKeyLength { .. })
            ),
            "public key {key:?} must be refused"
        );
    }
}

#[test]
fn signature_length_must_be_exactly_64_bytes() {
    let short = &VECTOR_SIGNATURE[..126];
    assert!(matches!(
        verify_p256_sha256_hex(VECTOR_MESSAGE, short, VECTOR_PUBLIC_KEY),
        Err(UpdateSupportError::InvalidSignatureLength { length: 63 })
    ));
    let long = format!("{VECTOR_SIGNATURE}00");
    assert!(matches!(
        verify_p256_sha256_hex(VECTOR_MESSAGE, &long, VECTOR_PUBLIC_KEY),
        Err(UpdateSupportError::InvalidSignatureLength { length: 65 })
    ));
}

#[test]
fn public_key_must_be_an_uncompressed_p256_point() {
    let compressed = format!("02{}", &VECTOR_PUBLIC_KEY[2..]);
    assert!(matches!(
        verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, &compressed),
        Err(UpdateSupportError::UnsupportedPublicKeyPoint { tag: 2 })
    ));

    let mut off_curve = String::from("04");
    off_curve.push_str(&"ff".repeat(64));
    assert!(matches!(
        verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, &off_curve),
        Err(UpdateSupportError::KeyImportFailed { .. })
    ));

    let digits = format!("04{}", "11".repeat(64));
    assert!(matches!(
        verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, &digits),
        Err(UpdateSupportError::KeyImportFailed { .. })
    ));
}

#[test]
fn repeated_verification_releases_every_handle() {
    for _ in 0..64 {
        verify_p256_sha256_hex(VECTOR_MESSAGE, VECTOR_SIGNATURE, VECTOR_PUBLIC_KEY).unwrap();
    }
}

#[test]
fn https_get_refuses_foreign_urls_before_any_socket() {
    for url in [
        "http://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "https://evil.example/adpi-service.exe",
        "https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/adpi-service.exe",
        "https://github.com:443/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "https://user@github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/adpi-service.exe",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x#fragment",
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\\b.exe",
        "https://github.com",
        "https:///adpi-service.exe",
        "",
    ] {
        let error = https_get(url).unwrap_err();
        assert!(
            matches!(error, UpdateSupportError::UrlRejected(_)),
            "expected {url:?} to be refused locally, got {error}"
        );
    }
}

#[test]
#[ignore = "performs real network requests; run only in an approved window"]
fn real_release_index_and_manifest_are_reachable_manually() {
    let index =
        https_get("https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest").unwrap();
    assert_eq!(index.status, 200);
    assert!(!index.body.is_empty());
    let parsed: serde_json::Value = serde_json::from_slice(&index.body).unwrap();
    let tag = parsed["tag_name"].as_str().expect("published tag");

    // This exercises the single explicit redirect: github.com answers 302 with
    // a Location on objects.githubusercontent.com, which the transport follows
    // once and only after validating the target.
    let manifest_url =
        format!("https://github.com/RomaFka28/AdaptiveDPI/releases/download/{tag}/release.json");
    let manifest = https_get(&manifest_url).unwrap();
    assert_eq!(manifest.status, 200);
    assert!(
        manifest.body.len() < 1024 * 1024,
        "release manifest is a small asset"
    );
}
