//! Pinned WinDivert trust anchor: parsing and validation of the embedded pins.

use serde::{Deserialize, Serialize};

use super::io_error;
use crate::service_manager::ServiceControlError;

/// Pinned trust anchor embedded at build time from the Task 8 contract.
///
/// The bytes are the repository document; a release build cannot substitute a
/// different anchor at run time.
pub const WINDIVERT_TRUST_ANCHOR_JSON: &str =
    include_str!("../../../../installer/windivert-trust.json");

/// Authored notice staged into the install root and copied by the installer.
///
/// The official archive does not contain this file, so it is committed here
/// and embedded in the binary.
pub const WINDIVERT_NOTICE_TEXT: &str = include_str!("../../../../installer/WinDivert-NOTICE.txt");

/// Authored LGPL written offer staged into the install root.
pub const WINDIVERT_SOURCE_OFFER_TEXT: &str =
    include_str!("../../../../installer/WinDivert-SOURCE-OFFER.txt");

/// Pinned x64 part of the WinDivert trust anchor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WindivertX64Anchor {
    /// Pinned DLL file name.
    pub dll_name: String,
    /// Pinned DLL size in bytes.
    pub dll_size: u64,
    /// Pinned DLL SHA-256, lowercase or uppercase hex.
    pub dll_sha256: String,
    /// Expected DLL Authenticode state: NotSigned or Valid.
    pub dll_authenticode: String,
    /// Pinned SYS file name.
    pub sys_name: String,
    /// Pinned SYS size in bytes.
    pub sys_size: u64,
    /// Pinned SYS SHA-256, lowercase or uppercase hex.
    pub sys_sha256: String,
    /// Expected SYS Authenticode state; installs require Valid.
    pub sys_authenticode: String,
    /// Expected SYS file version, major.minor.
    pub sys_file_version: String,
    /// Informational publisher subject; never used as the trust decision.
    #[serde(default)]
    pub publisher_subject: Option<String>,
    /// Publisher certificate thumbprint that signed the SYS.
    pub publisher_thumbprint: String,
    /// Additional official binary names allowed in a package but never
    /// copied, such as the x86 companion driver.
    #[serde(default)]
    pub allowed_extra_binary_names: Vec<String>,
}

/// Task 8 trust anchor for the official WinDivert package.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WindivertTrustAnchor {
    /// Anchor schema version; only 1 is accepted.
    pub schema_version: u32,
    /// Product name; only WinDivert is accepted.
    pub product: String,
    /// Official package version, major.minor.patch.
    pub version: String,
    /// Official HTTPS download URL.
    pub package_url: String,
    /// Pinned archive size in bytes.
    pub package_size: u64,
    /// Pinned archive SHA-256.
    pub package_sha256: String,
    /// x64 file pins.
    pub x64: WindivertX64Anchor,
    /// LGPL licence file name.
    pub license_file: String,
    /// Pinned LGPL licence size in bytes.
    pub license_size: u64,
    /// Pinned LGPL licence SHA-256.
    pub license_sha256: String,
    /// LGPL written-offer file name.
    pub source_offer_file: String,
    /// Upstream notice file name.
    pub notice_file: String,
    /// Free-form notes from the anchor document.
    #[serde(default)]
    pub notes: Option<String>,
}

/// Parses and validates an embedded or caller-supplied trust anchor.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the JSON is malformed or any pinned
/// value is missing, out of range or internally inconsistent.
pub fn parse_windivert_trust_anchor(
    json: &str,
) -> Result<WindivertTrustAnchor, ServiceControlError> {
    let anchor: WindivertTrustAnchor = serde_json::from_str(json).map_err(|error| {
        io_error(format!(
            "the WinDivert trust anchor is not valid JSON: {error}"
        ))
    })?;
    validate_windivert_anchor(&anchor)?;
    Ok(anchor)
}

/// Parses the pinned repository trust anchor.
///
/// # Errors
///
/// Forwards [parse_windivert_trust_anchor].
pub fn pinned_windivert_trust_anchor() -> Result<WindivertTrustAnchor, ServiceControlError> {
    parse_windivert_trust_anchor(WINDIVERT_TRUST_ANCHOR_JSON)
}

pub(super) fn validate_windivert_anchor(
    anchor: &WindivertTrustAnchor,
) -> Result<(), ServiceControlError> {
    if anchor.schema_version != 1 {
        return Err(io_error(
            "the WinDivert trust anchor schema_version must be 1",
        ));
    }
    if anchor.product != "WinDivert" {
        return Err(io_error(
            "the WinDivert trust anchor product must be WinDivert",
        ));
    }
    if !valid_version(&anchor.version, 3) {
        return Err(io_error(
            "the WinDivert trust anchor version must be major.minor.patch",
        ));
    }
    if !anchor.package_url.starts_with("https://") {
        return Err(io_error(
            "the WinDivert trust anchor package_url must use https",
        ));
    }
    if anchor.package_size == 0 || !is_sha256_hex(&anchor.package_sha256) {
        return Err(io_error(
            "the WinDivert trust anchor archive size or SHA-256 is invalid",
        ));
    }

    let x64 = &anchor.x64;
    for (name, label) in [
        (&x64.dll_name, "dll_name"),
        (&x64.sys_name, "sys_name"),
        (&anchor.license_file, "license_file"),
        (&anchor.notice_file, "notice_file"),
        (&anchor.source_offer_file, "source_offer_file"),
    ] {
        if !is_flat_name(name) {
            return Err(io_error(format!(
                "the WinDivert trust anchor {label} must be a flat file name"
            )));
        }
    }
    if x64.dll_name.eq_ignore_ascii_case(&x64.sys_name) {
        return Err(io_error(
            "the WinDivert trust anchor DLL and SYS names must differ",
        ));
    }
    if x64.dll_size == 0
        || x64.sys_size == 0
        || !is_sha256_hex(&x64.dll_sha256)
        || !is_sha256_hex(&x64.sys_sha256)
    {
        return Err(io_error(
            "the WinDivert trust anchor file size or SHA-256 is invalid",
        ));
    }
    if !matches!(x64.dll_authenticode.as_str(), "NotSigned" | "Valid") {
        return Err(io_error(
            "the WinDivert trust anchor dll_authenticode must be NotSigned or Valid",
        ));
    }
    if x64.sys_authenticode != "Valid" {
        return Err(io_error(
            "the WinDivert trust anchor sys_authenticode must be Valid",
        ));
    }
    if !valid_version(&x64.sys_file_version, 2) {
        return Err(io_error(
            "the WinDivert trust anchor sys_file_version must be major.minor",
        ));
    }
    let package_prefix = anchor
        .version
        .rsplit_once('.')
        .map_or("", |(prefix, _)| prefix);
    if package_prefix != x64.sys_file_version {
        return Err(io_error(format!(
            "the WinDivert trust anchor version {} does not match sys_file_version {}",
            anchor.version, x64.sys_file_version
        )));
    }
    if !is_thumbprint_hex(&x64.publisher_thumbprint) {
        return Err(io_error(
            "the WinDivert trust anchor publisher_thumbprint must be 40 hex characters",
        ));
    }
    if anchor.license_size == 0 || !is_sha256_hex(&anchor.license_sha256) {
        return Err(io_error(
            "the WinDivert trust anchor license size or SHA-256 is invalid",
        ));
    }

    let mut extras: Vec<String> = Vec::new();
    for name in &x64.allowed_extra_binary_names {
        if !is_flat_name(name) {
            return Err(io_error(
                "the WinDivert trust anchor allowed_extra_binary_names must be flat file names",
            ));
        }
        if extras.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
            return Err(io_error(format!(
                "the WinDivert trust anchor repeats the extra binary {name:?}"
            )));
        }
        extras.push(name.clone());
    }

    let documents = [
        &anchor.license_file,
        &anchor.notice_file,
        &anchor.source_offer_file,
    ];
    for (index, name) in documents.iter().enumerate() {
        if documents
            .iter()
            .skip(index + 1)
            .any(|other| other.eq_ignore_ascii_case(name))
        {
            return Err(io_error(
                "the WinDivert trust anchor document names must be distinct",
            ));
        }
    }
    Ok(())
}

pub(super) fn valid_version(value: &str, parts: usize) -> bool {
    let pieces: Vec<&str> = value.split('.').collect();
    pieces.len() == parts
        && pieces
            .iter()
            .all(|piece| !piece.is_empty() && piece.bytes().all(|byte| byte.is_ascii_digit()))
}

pub(super) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn is_thumbprint_hex(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn is_flat_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':'])
        && !name.bytes().any(|byte| byte < 0x20)
}
