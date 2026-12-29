//! Update manifest verification, strict anti-downgrade, and crash-recovery
//! journal for macOS releases.
//!
//! This module performs pure offline verification (no network fetches and no
//! self-modifying binary execution).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::MacError;

/// Strict three-part semantic version (`major.minor.patch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemVer {
    /// Major version.
    pub major: u32,
    /// Minor version.
    pub minor: u32,
    /// Patch version.
    pub patch: u32,
}

impl SemVer {
    /// Parse a strict `major.minor.patch` version string.
    ///
    /// # Errors
    ///
    /// Returns a validation error on empty, malformed, or overflowing segments.
    pub fn parse(raw: &str) -> Result<Self, MacError> {
        let mut parts = raw.trim().split('.');
        let major = parse_part(parts.next(), raw)?;
        let minor = parse_part(parts.next(), raw)?;
        let patch = parse_part(parts.next(), raw)?;
        if parts.next().is_some() {
            return Err(MacError::Validation(format!("invalid semver: {raw}")));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_part(part: Option<&str>, full: &str) -> Result<u32, MacError> {
    let text = part.ok_or_else(|| MacError::Validation(format!("invalid semver: {full}")))?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MacError::Validation(format!("invalid semver: {full}")));
    }
    text.parse::<u32>()
        .map_err(|_| MacError::Validation(format!("invalid semver: {full}")))
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

/// Signed/attested release metadata for macOS app + backend updates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    /// Target release version (`major.minor.patch`).
    pub version: String,
    /// Minimum compatible IPC protocol version.
    pub ipc_protocol_version: u32,
    /// Expected Apple Developer Team ID.
    pub team_id: String,
    /// Expected host bundle identifier.
    pub bundle_id: String,
    /// Lowercase hex SHA-256 digest of the update payload archive.
    pub payload_sha256: String,
    /// Optional signature status recorded by the verifier; never blindly trusted.
    #[serde(default)]
    pub signature_present: bool,
}

/// Expected local identity and compatibility requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateExpectations<'a> {
    /// Currently installed version.
    pub current_version: &'a str,
    /// Expected Apple Team ID.
    pub expected_team_id: &'a str,
    /// Expected host bundle ID.
    pub expected_bundle_id: &'a str,
    /// Active IPC protocol version supported by the running app.
    pub expected_ipc_version: u32,
    /// Actual lowercase hex SHA-256 digest of the staged payload.
    pub actual_payload_sha256: &'a str,
}

/// Structured outcome of offline release verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVerification {
    /// True only when every integrity, identity, version, and compatibility check passed.
    pub allowed: bool,
    /// Short machine-readable result code.
    pub reason: &'static str,
    /// Parsed target version when valid.
    pub target_version: Option<String>,
}

/// Compute lowercase hex SHA-256 digest for arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verify a release manifest against local expectations (fail-closed).
#[must_use]
pub fn verify_manifest(
    manifest: &ReleaseManifest,
    expected: &UpdateExpectations<'_>,
) -> UpdateVerification {
    let Ok(current) = SemVer::parse(expected.current_version) else {
        return reject("invalid_current_version", None);
    };
    let Ok(target) = SemVer::parse(&manifest.version) else {
        return reject("invalid_target_version", None);
    };
    if target <= current {
        return reject("downgrade_or_same_version", Some(manifest.version.clone()));
    }
    if manifest.ipc_protocol_version != expected.expected_ipc_version {
        return reject("ipc_protocol_mismatch", Some(manifest.version.clone()));
    }
    if !manifest.signature_present {
        return reject("missing_signature", Some(manifest.version.clone()));
    }
    if expected.expected_team_id.is_empty() || manifest.team_id != expected.expected_team_id {
        return reject("team_id_mismatch", Some(manifest.version.clone()));
    }
    if expected.expected_bundle_id.is_empty() || manifest.bundle_id != expected.expected_bundle_id {
        return reject("bundle_id_mismatch", Some(manifest.version.clone()));
    }
    if !is_valid_sha256_hex(&manifest.payload_sha256)
        || !is_valid_sha256_hex(expected.actual_payload_sha256)
    {
        return reject("invalid_sha256", Some(manifest.version.clone()));
    }
    if !constant_time_eq_ascii_lower(&manifest.payload_sha256, expected.actual_payload_sha256) {
        return reject("sha256_mismatch", Some(manifest.version.clone()));
    }
    UpdateVerification {
        allowed: true,
        reason: "ok",
        target_version: Some(manifest.version.clone()),
    }
}

fn reject(reason: &'static str, target_version: Option<String>) -> UpdateVerification {
    UpdateVerification {
        allowed: false,
        reason,
        target_version,
    }
}

fn constant_time_eq_ascii_lower(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// Update transaction state persisted for crash recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// No update in progress.
    Idle,
    /// Payload staged beside the active installation.
    Staged,
    /// Manifest, digest, and version checks succeeded.
    Verified,
    /// Swap completed and active version confirmed.
    Committed,
    /// Reverted to the previous version after failure or interruption.
    RolledBack,
}

/// Crash-recovery journal for staged updates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateJournal {
    /// Previous known-good version.
    pub previous_version: String,
    /// Target version being installed, if any.
    pub target_version: Option<String>,
    /// Current transaction phase.
    pub state: UpdateState,
}

impl UpdateJournal {
    /// Create an idle journal pinned to `current_version`.
    #[must_use]
    pub fn idle(current_version: impl Into<String>) -> Self {
        Self {
            previous_version: current_version.into(),
            target_version: None,
            state: UpdateState::Idle,
        }
    }

    /// Record that a payload was staged next to the active install.
    pub fn stage(&mut self, target_version: impl Into<String>) {
        self.target_version = Some(target_version.into());
        self.state = UpdateState::Staged;
    }

    /// Mark the staged payload verified.
    ///
    /// # Errors
    ///
    /// Returns a validation error if called before staging.
    pub fn mark_verified(&mut self) -> Result<(), MacError> {
        if self.state != UpdateState::Staged {
            return Err(MacError::Validation(
                "cannot verify un-staged update".into(),
            ));
        }
        self.state = UpdateState::Verified;
        Ok(())
    }

    /// Commit the verified update and update `previous_version`.
    ///
    /// # Errors
    ///
    /// Returns a validation error if called before verification.
    pub fn commit(&mut self) -> Result<(), MacError> {
        if self.state != UpdateState::Verified {
            return Err(MacError::Validation(
                "cannot commit unverified update".into(),
            ));
        }
        if let Some(target) = self.target_version.take() {
            self.previous_version = target;
        }
        self.state = UpdateState::Committed;
        Ok(())
    }

    /// Recover from an interrupted transaction on startup.
    ///
    /// Returns `true` if recovery rolled back an incomplete `Staged` or
    /// `Verified` update.
    pub fn recover_interrupted(&mut self) -> bool {
        match self.state {
            UpdateState::Staged | UpdateState::Verified => {
                self.target_version = None;
                self.state = UpdateState::RolledBack;
                true
            }
            UpdateState::Idle | UpdateState::Committed | UpdateState::RolledBack => false,
        }
    }
}
