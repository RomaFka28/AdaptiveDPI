//! Verified automatic updates through GitHub Releases.
//!
//! The updater follows the stable channel only. It downloads the release
//! manifest, checks every asset against its SHA-256 digest and the release
//! attestation, validates the versioned strategies/config documents against the
//! active schema, then runs one staged update:
//!
//! maintenance -> stop -> replace own executable/config -> start -> self-test
//! -> commit, with an automatic rollback to the previous version on failure.
//!
//! Scope rules enforced here:
//!
//! * only AdaptiveDPI executables and versioned strategies/config are eligible;
//! * WinDivert DLL/SYS files and any other foreign artifact are rejected before
//!   a single byte is downloaded;
//! * nothing from a release is executed, only copied into the install root;
//! * the manifest URL and every asset URL must point at the pinned GitHub
//!   repository release path (or at the deliberate GitHub object host);
//! * the staged directory on disk is never a trust root: verified digests travel
//!   from StagedRelease through UpdatePlan and are re-checked during install;
//! * one updater per install root, enforced by a cross-process lock file that is
//!   held from maintenance through self-test and rollback.
//!
//! Release gate: the signature check is injected through AttestationTrust.
//! The Windows P-256/SHA-256 verifier and the bounded WinHTTP transport are
//! prepared in adpi-win and wrapped by adpi-cli, but this module keeps the
//! fail-closed FailClosedTrust default: the CLI update dispatch is intentionally
//! unwired and no production release public key is pinned yet, so every update
//! is refused before download.
//!
//! Asset contract: the manifest lists flat asset names only —
//! `adpi-cli.exe`, `adpi-service.exe`, `service.toml`, `domains.toml`,
//! `strategies.toml`. Packaging is owned by the final Task 16
//! `scripts/release.ps1`, which copies both executables from cargo
//! `compiler-artifact` messages, declares every packaged file length as `size`
//! and computes the checksums over exactly those bytes. This module only
//! validates and consumes that contract; it never repackages, renames or
//! rewrites the producer output, and a zero or missing size is refused.
//!
//! The updater owns the local install root, so it also has to survive
//! `adpi-cli.exe` updating itself: the running image is renamed to a unique old
//! path before the new file is written, and a rename that Windows refuses fails
//! closed with SelfUpdateRequiresRestart before any installed file changes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adpi_config::{
    migrate_service_toml, validate_bundle, ConfigBundle, ConfigStore, DirectoryLock, DomainRule,
    DomainsFile, FileConfigStore, RuleAction, StrategiesFile, SystemClock, ACTIVE_FILE_NAME,
    DOMAINS_FILE, SCHEMA_VERSION, SERVICE_FILE, STRATEGIES_FILE,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use crate::{ServiceControl, ServiceError, ServiceHost, ServiceState};

/// Channel the service is allowed to install from.
pub const STABLE_CHANNEL: &str = "stable";
/// GitHub endpoint that returns the latest published release.
pub const LATEST_STABLE_RELEASE_URL: &str =
    "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest";
/// Asset name of the signed release manifest.
pub const RELEASE_MANIFEST_ASSET: &str = "release.json";
/// Asset name of the signed full-app setup manifest.
pub const SETUP_MANIFEST_ASSET: &str = "setup-release.json";
/// Asset name of the full-app installer binary.
pub const SETUP_BINARY_ASSET: &str = "AdaptiveDPI-Setup.exe";
/// Maximum accepted size of `AdaptiveDPI-Setup.exe` (64 MiB).
pub const MAX_SETUP_ASSET_BYTES: u64 = 64 * 1024 * 1024;
/// Asset name of the staging manifest written next to downloaded files.
pub const STAGED_MANIFEST_FILE: &str = "staged.json";
/// Asset name of the signed release manifest copied next to handoff files.
pub const RELEASE_MANIFEST_FILE: &str = "release.json";
/// File that records the installed version inside the install root.
pub use adpi_config::UPDATE_STATE_FILE as INSTALL_STATE_FILE;
/// Directory with the previous version kept for rollback.
pub use adpi_config::{UPDATE_BACKUP_DIR, UPDATE_LOCK_FILE};
/// Lock file held by the single active updater of an install root.
/// GitHub repository that publishes AdaptiveDPI releases.
pub const RELEASE_REPOSITORY: &str = "RomaFka28/AdaptiveDPI";
/// Path prefix every GitHub-hosted release asset of that repository must use.
///
/// Together with the https://github.com authority this is the pinned release
/// download URL space: no other repository, tag path or object host outside
/// the deliberate GitHub object host may be fetched.
const GITHUB_RELEASE_DOWNLOAD_PATH: &str = "/RomaFka28/AdaptiveDPI/releases/download/";

/// Maximum number of staging attempts kept next to the install root.
pub const MAX_STAGED_DIRECTORIES: usize = 4;
/// Age after which an unlocked staging attempt counts as abandoned.
pub const STAGING_ATTEMPT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Lock file held open while a staging attempt is in use.
const STAGING_ATTEMPT_LOCK: &str = ".lock";
/// Marker written when a rollback starts and removed when it restores cleanly.
///
/// A leftover backup alone says nothing: a failed `commit` after a successful
/// update leaves one too, and refusing on it would block updates forever.
const ROLLBACK_PENDING_MARKER: &str = ".rollback-pending";
/// Maximum number of version directories kept under UPDATE_BACKUP_DIR.
pub const MAX_BACKUP_VERSIONS: usize = 2;

/// Maximum accepted size of the release index or manifest.
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum accepted size of one downloaded asset.
const MAX_ASSET_BYTES: usize = 32 * 1024 * 1024;
/// Hosts allowed for release manifests and assets.
const ALLOWED_ASSET_HOSTS: [&str; 3] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
/// Host of the pinned release index endpoint.
const RELEASE_INDEX_HOST: &str = "api.github.com";
/// Maximum accepted length of a URL handed to a release transport.
const MAX_TRANSPORT_URL_BYTES: usize = 4096;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Internal SHA-256 implementation.
///
/// The updater needs a digest without pulling a hashing crate into the
/// dependency graph. The implementation is checked against the FIPS 180-4
/// known-answer vectors in the unit tests below.
use sha2::{Digest, Sha256};

/// Hashes bytes with SHA-256.
///
/// Exposed so release tooling and tests can build checksums with the same
/// implementation the updater verifies against.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Sha256Digest(hasher.finalize().into())
}

/// SHA-256 digest of one release asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a 64-character hexadecimal digest.
    pub fn parse_hex(text: &str) -> Result<Self, UpdateError> {
        if text.len() != 64 {
            return Err(UpdateError::Parse(format!(
                "sha256 digest must have 64 hex characters, got {}",
                text.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (slot, pair) in bytes
            .iter_mut()
            .zip(text.as_bytes().as_chunks::<2>().0.iter())
        {
            let high = hex_value(pair[0])?;
            let low = hex_value(pair[1])?;
            *slot = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the digest as lowercase hexadecimal text.
    #[must_use]
    pub fn to_hex(self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.0 {
            text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
            text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
        }
        text
    }
}

fn hex_value(byte: u8) -> Result<u8, UpdateError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(UpdateError::Parse(format!(
            "sha256 digest contains non-hex character {}",
            char::from(byte)
        ))),
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_hex(&text).map_err(serde::de::Error::custom)
    }
}

/// Release version in major.minor.patch form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion {
    major: u32,
    minor: u32,
    patch: u32,
}

impl ReleaseVersion {
    /// Creates a version from its numeric components.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses 1.2.3 or a v1.2.3 git tag.
    ///
    /// Pre-release suffixes are rejected: this updater only accepts the stable
    /// channel.
    pub fn parse(text: &str) -> Result<Self, UpdateError> {
        let trimmed = text
            .strip_prefix('v')
            .or_else(|| text.strip_prefix('V'))
            .unwrap_or(text);
        let mut parts = trimmed.split('.');
        let major = version_component(parts.next(), trimmed)?;
        let minor = version_component(parts.next(), trimmed)?;
        let patch = version_component(parts.next(), trimmed)?;
        if parts.next().is_some() {
            return Err(UpdateError::Parse(format!(
                "version {trimmed} has more than three components"
            )));
        }
        Ok(Self::new(major, minor, patch))
    }

    /// Returns the major component.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// Returns the minor component.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }

    /// Returns the patch component.
    #[must_use]
    pub const fn patch(self) -> u32 {
        self.patch
    }
}

fn version_component(part: Option<&str>, full: &str) -> Result<u32, UpdateError> {
    let part = part.filter(|part| !part.is_empty()).ok_or_else(|| {
        UpdateError::Parse(format!("version {full} is missing a numeric component"))
    })?;
    if !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UpdateError::Parse(format!(
            "version component {part} of {full} is not numeric"
        )));
    }
    part.parse::<u32>().map_err(|error| {
        UpdateError::Parse(format!(
            "version component {part} of {full} is invalid: {error}"
        ))
    })
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Serialize for ReleaseVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ReleaseVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Release channel accepted by the updater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    /// Stable channel published from protected main.
    Stable,
}

impl ReleaseChannel {
    /// Parses a channel name; anything except stable is refused.
    pub fn parse(text: &str) -> Result<Self, UpdateError> {
        if text == STABLE_CHANNEL {
            Ok(Self::Stable)
        } else {
            Err(UpdateError::UnsupportedChannel(text.to_owned()))
        }
    }

    /// Returns the channel name as it appears in the manifest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        STABLE_CHANNEL
    }
}

impl fmt::Display for ReleaseChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of release artifact the updater may install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetKind {
    /// adpi-service.exe of AdaptiveDPI.
    ServiceExecutable,
    /// adpi-cli.exe of AdaptiveDPI.
    CliExecutable,
    /// Versioned strategy catalog.
    Strategies,
    /// Service configuration document.
    ServiceConfig,
    /// Domain rules document.
    Domains,
    /// Task 8 WinDivert package verifier script shipped beside the CLI.
    VerifierScript,
}

/// Maps an asset name to the only artifact kinds the updater may install.
///
/// Everything else, in particular WinDivert DLL/SYS drivers, foreign
/// executables and any path-like name, is rejected.
pub fn classify_asset(name: &str) -> Result<AssetKind, UpdateError> {
    if name.is_empty() {
        return Err(forbidden_asset(name, "asset name is empty"));
    }
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(forbidden_asset(name, "asset name contains a path"));
    }
    let lowercase = name.to_ascii_lowercase();
    // The verifier is a script, not a driver: the installer needs it next to
    // the CLI, and the generic WinDivert-driver rejection must not block it.
    if name == "verify-windivert-package.ps1" {
        return Ok(AssetKind::VerifierScript);
    }
    if lowercase.contains("windivert") {
        return Err(forbidden_asset(
            name,
            "WinDivert is updated only by the installer",
        ));
    }
    if lowercase.ends_with(".dll") || lowercase.ends_with(".sys") {
        return Err(forbidden_asset(
            name,
            "drivers and libraries are not auto-updated",
        ));
    }

    match name {
        "adpi-service.exe" => Ok(AssetKind::ServiceExecutable),
        "adpi-cli.exe" => Ok(AssetKind::CliExecutable),
        "strategies.toml" => Ok(AssetKind::Strategies),
        "service.toml" => Ok(AssetKind::ServiceConfig),
        "domains.toml" => Ok(AssetKind::Domains),
        _ if lowercase.ends_with(".exe") => Err(forbidden_asset(
            name,
            "executable is not an AdaptiveDPI artifact",
        )),
        _ => Err(forbidden_asset(
            name,
            "asset is not an AdaptiveDPI artifact",
        )),
    }
}

fn forbidden_asset(name: &str, reason: &str) -> UpdateError {
    UpdateError::ForbiddenAsset {
        name: name.to_owned(),
        reason: reason.to_owned(),
    }
}

/// One downloadable asset of a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAsset {
    /// File name inside the install root.
    pub name: String,
    /// HTTPS download location on GitHub.
    pub url: String,
    /// Declared size in bytes; required in the manifest.
    ///
    /// A missing field is a parse error and zero is rejected: an unmeasured
    /// artifact cannot be verified against a downloaded length, so a release
    /// without a real size fails closed before download.
    pub size: u64,
}

/// One subject of a release attestation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationSubject {
    /// Asset name covered by the signature.
    pub name: String,
    /// Digest the attestation binds to that asset.
    pub sha256: Sha256Digest,
}

/// Detached attestation of the release artifacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    /// In-toto predicate type of the signed statement.
    pub predicate_type: String,
    /// Every artifact covered by the signature.
    pub subjects: Vec<AttestationSubject>,
    /// Detached signature over AttestationStatement::canonical_bytes.
    pub signature: String,
}

/// Signed statement that binds release version, channel and asset digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationStatement {
    /// Released version.
    pub version: ReleaseVersion,
    /// Release channel.
    pub channel: ReleaseChannel,
    /// Artifacts covered by the signature, sorted by name.
    pub subjects: Vec<AttestationSubject>,
}

impl AttestationStatement {
    /// Returns the canonical byte string the release signature covers.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut text = String::from("adaptivedpi-attestation-v1\n");
        text.push_str(&format!("version={}\n", self.version));
        text.push_str(&format!("channel={}\n", self.channel.as_str()));
        for subject in &self.subjects {
            text.push_str(&format!("subject={}\n", subject.name));
            text.push_str(&format!("sha256={}\n", subject.sha256));
        }
        text.into_bytes()
    }
}

/// Verifies the detached release signature.
///
/// The production implementation must check the signature over
/// AttestationStatement::canonical_bytes with a release key pinned in the
/// build. Until such a verifier exists, FailClosedTrust refuses every release.
pub trait AttestationTrust {
    /// Verifies the detached signature of the release statement.
    fn verify(&self, statement: &AttestationStatement, signature: &str) -> Result<(), UpdateError>;
}

/// Trust anchor that refuses every release.
///
/// This is the fail-closed default for builds without a pinned release key: it
/// blocks the update before any asset is downloaded.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedTrust;

impl AttestationTrust for FailClosedTrust {
    fn verify(
        &self,
        _statement: &AttestationStatement,
        _signature: &str,
    ) -> Result<(), UpdateError> {
        Err(UpdateError::AttestationSignatureRejected {
            reason: "no pinned release verifier is available in this build".to_owned(),
        })
    }
}

/// Release metadata parsed from the signed release.json asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseMetadata {
    /// Released version.
    pub version: ReleaseVersion,
    /// Release channel.
    pub channel: ReleaseChannel,
    /// Downloadable artifacts.
    pub assets: Vec<ReleaseAsset>,
    /// SHA-256 digest of every artifact, keyed by asset name.
    pub checksums: BTreeMap<String, Sha256Digest>,
    /// Detached attestation of the same artifacts.
    pub attestation: Attestation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseMetadataWire {
    version: String,
    channel: String,
    assets: Vec<ReleaseAsset>,
    checksums: BTreeMap<String, Sha256Digest>,
    attestation: Attestation,
}

impl ReleaseMetadata {
    /// Parses a release manifest and resolves the typed version and channel.
    pub fn from_json(bytes: &[u8]) -> Result<Self, UpdateError> {
        let wire: ReleaseMetadataWire = serde_json::from_slice(bytes).map_err(|error| {
            UpdateError::Parse(format!("release manifest is not valid JSON: {error}"))
        })?;
        Ok(Self {
            version: ReleaseVersion::parse(&wire.version)?,
            channel: ReleaseChannel::parse(&wire.channel)?,
            assets: wire.assets,
            checksums: wire.checksums,
            attestation: wire.attestation,
        })
    }

    /// Serializes this manifest into JSON compatible with [`Self::from_json`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        serde_json::to_vec_pretty(self).map_err(|error| UpdateError::Parse(error.to_string()))
    }

    /// Returns the asset with the given name.
    #[must_use]
    pub fn asset(&self, name: &str) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|asset| asset.name == name)
    }

    /// Rejects metadata that cannot be installed safely.
    ///
    /// The check is pure and runs before any download: every asset must be an
    /// AdaptiveDPI artifact, carry a checksum and be covered by the
    /// attestation with exactly that checksum.
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.assets.is_empty() {
            return Err(UpdateError::MissingAsset(
                "release has no assets".to_owned(),
            ));
        }
        let mut names = BTreeSet::new();
        for asset in &self.assets {
            classify_asset(&asset.name)?;
            check_release_asset_url(&asset.name, &asset.url)?;
            if !names.insert(asset.name.as_str()) {
                return Err(UpdateError::AttestationMismatch {
                    reason: format!("asset {} is listed twice", asset.name),
                });
            }
            if asset.size == 0 {
                return Err(UpdateError::EmptyAsset(asset.name.clone()));
            }
            if !self.checksums.contains_key(&asset.name) {
                return Err(UpdateError::MissingChecksum(asset.name.clone()));
            }
        }
        for name in self.checksums.keys() {
            if !names.contains(name.as_str()) {
                return Err(UpdateError::UnknownChecksum(name.clone()));
            }
        }
        if self.attestation.predicate_type.trim().is_empty() {
            return Err(UpdateError::AttestationMismatch {
                reason: "attestation predicate_type is empty".to_owned(),
            });
        }
        if self.attestation.signature.trim().is_empty() {
            return Err(UpdateError::AttestationMismatch {
                reason: "attestation signature is empty".to_owned(),
            });
        }
        let mut attested = BTreeSet::new();
        for subject in &self.attestation.subjects {
            classify_asset(&subject.name)?;
            let Some(checksum) = self.checksums.get(&subject.name) else {
                return Err(UpdateError::AttestationMismatch {
                    reason: format!("attestation covers an unknown asset {}", subject.name),
                });
            };
            if checksum != &subject.sha256 {
                return Err(UpdateError::AttestationMismatch {
                    reason: format!(
                        "attestation digest of {} does not match the release checksum",
                        subject.name
                    ),
                });
            }
            if !attested.insert(subject.name.as_str()) {
                return Err(UpdateError::AttestationMismatch {
                    reason: format!("attestation lists {} twice", subject.name),
                });
            }
        }
        if attested.len() != self.assets.len() {
            return Err(UpdateError::AttestationMismatch {
                reason: "attestation does not cover every release asset".to_owned(),
            });
        }
        Ok(())
    }

    /// Verifies the detached attestation over this manifest.
    ///
    /// Check-only and up-to-date paths never download an asset, so this is the
    /// only signature check they perform: an unsigned or wrongly signed
    /// manifest must fail before its version is reported as available or
    /// already installed.
    pub fn verify_attestation(&self, trust: &dyn AttestationTrust) -> Result<(), UpdateError> {
        trust.verify(&self.attestation_statement(), &self.attestation.signature)
    }

    /// Builds the statement the release signature must cover.
    #[must_use]
    pub fn attestation_statement(&self) -> AttestationStatement {
        let mut subjects = self.attestation.subjects.clone();
        subjects.sort();
        AttestationStatement {
            version: self.version,
            channel: self.channel,
            subjects,
        }
    }
}

/// Signed release metadata for the full-app installer (`setup-release.json`).
///
/// Kept separate from [`ReleaseMetadata`] (`release.json`) so legacy clients
/// only see updater artifacts while newer clients can verify and download
/// `AdaptiveDPI-Setup.exe` using the same P-256 attestation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupReleaseMetadata {
    /// Released version.
    pub version: ReleaseVersion,
    /// Release channel.
    pub channel: ReleaseChannel,
    /// Single installer asset (`AdaptiveDPI-Setup.exe`).
    pub asset: ReleaseAsset,
    /// Expected SHA-256 digest of the installer asset.
    pub sha256: Sha256Digest,
    /// Detached attestation covering the installer asset.
    pub attestation: Attestation,
}

impl SetupReleaseMetadata {
    /// Parses `setup-release.json` and validates its structure and invariants.
    pub fn from_json(bytes: &[u8]) -> Result<Self, UpdateError> {
        let wire: ReleaseMetadataWire = serde_json::from_slice(bytes).map_err(|error| {
            UpdateError::Parse(format!("setup release manifest is not valid JSON: {error}"))
        })?;
        let version = ReleaseVersion::parse(&wire.version)?;
        let channel = ReleaseChannel::parse(&wire.channel)?;
        if wire.assets.len() != 1 {
            return Err(UpdateError::AttestationMismatch {
                reason: format!(
                    "setup manifest must declare exactly 1 asset ({SETUP_BINARY_ASSET}), found {}",
                    wire.assets.len()
                ),
            });
        }
        let asset = wire.assets.into_iter().next().expect("checked len == 1");
        if asset.name != SETUP_BINARY_ASSET {
            return Err(forbidden_asset(
                &asset.name,
                "setup manifest may only declare AdaptiveDPI-Setup.exe",
            ));
        }
        let Some(sha256) = wire.checksums.get(SETUP_BINARY_ASSET).copied() else {
            return Err(UpdateError::MissingChecksum(SETUP_BINARY_ASSET.to_owned()));
        };
        if wire.checksums.len() != 1 {
            let extra = wire
                .checksums
                .keys()
                .find(|name| name.as_str() != SETUP_BINARY_ASSET)
                .cloned()
                .unwrap_or_default();
            return Err(UpdateError::UnknownChecksum(extra));
        }
        let metadata = Self {
            version,
            channel,
            asset,
            sha256,
            attestation: wire.attestation,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Validates that the setup manifest declares only `AdaptiveDPI-Setup.exe`
    /// with a safe URL, non-zero bounded size, matching checksum and attestation.
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.asset.name != SETUP_BINARY_ASSET {
            return Err(forbidden_asset(
                &self.asset.name,
                "setup manifest may only declare AdaptiveDPI-Setup.exe",
            ));
        }
        check_release_asset_url(&self.asset.name, &self.asset.url)?;
        if self.asset.size == 0 {
            return Err(UpdateError::EmptyAsset(self.asset.name.clone()));
        }
        if self.asset.size > MAX_SETUP_ASSET_BYTES {
            return Err(UpdateError::ResponseTooLarge {
                url: self.asset.url.clone(),
                limit: usize::try_from(MAX_SETUP_ASSET_BYTES).unwrap_or(usize::MAX),
            });
        }
        if self.attestation.predicate_type.trim().is_empty() {
            return Err(UpdateError::AttestationMismatch {
                reason: "attestation predicate_type is empty".to_owned(),
            });
        }
        if self.attestation.signature.trim().is_empty() {
            return Err(UpdateError::AttestationMismatch {
                reason: "attestation signature is empty".to_owned(),
            });
        }
        if self.attestation.subjects.len() != 1 {
            return Err(UpdateError::AttestationMismatch {
                reason: format!(
                    "setup attestation must cover exactly 1 subject ({SETUP_BINARY_ASSET}), found {}",
                    self.attestation.subjects.len()
                ),
            });
        }
        let subject = &self.attestation.subjects[0];
        if subject.name != SETUP_BINARY_ASSET {
            return Err(UpdateError::AttestationMismatch {
                reason: format!("setup attestation covers unexpected asset {}", subject.name),
            });
        }
        if subject.sha256 != self.sha256 {
            return Err(UpdateError::AttestationMismatch {
                reason: format!(
                    "attestation digest of {SETUP_BINARY_ASSET} does not match the release checksum"
                ),
            });
        }
        Ok(())
    }

    /// Verifies the detached attestation over this setup manifest.
    pub fn verify_attestation(&self, trust: &dyn AttestationTrust) -> Result<(), UpdateError> {
        trust.verify(&self.attestation_statement(), &self.attestation.signature)
    }

    /// Builds the canonical statement the release signature must cover.
    #[must_use]
    pub fn attestation_statement(&self) -> AttestationStatement {
        let mut subjects = self.attestation.subjects.clone();
        subjects.sort();
        AttestationStatement {
            version: self.version,
            channel: self.channel,
            subjects,
        }
    }
}

/// Media type the release transport must request.
///
/// The GitHub asset endpoint answers with JSON metadata unless the client asks
/// for `application/octet-stream`, so the accept type is part of the request
/// instead of a transport-wide constant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Accept {
    /// GitHub JSON document: release index and signed manifest.
    #[default]
    Json,
    /// Raw bytes of a release asset.
    OctetStream,
}

/// One HTTP GET request issued by the release client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// Absolute URL.
    pub url: String,
    /// Media type the server must return.
    pub accept: Accept,
}

impl HttpRequest {
    /// Creates a GET request for a JSON document at url.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            accept: Accept::Json,
        }
    }

    /// Creates a GET request for raw release-asset bytes at url.
    #[must_use]
    pub fn asset(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            accept: Accept::OctetStream,
        }
    }
}

/// Response returned by a ReleaseTransport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Creates a 200 OK response.
    #[must_use]
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
        }
    }
}

/// Injected HTTP transport.
///
/// Production code wraps a pinned HTTPS client; tests inject a fake. The
/// updater never opens a socket by itself.
pub trait ReleaseTransport {
    /// Performs one GET request.
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError>;
}

#[derive(Deserialize)]
struct ReleaseIndex {
    tag_name: String,
    // Both markers are required: an index that omits draft or prerelease
    // cannot be proven stable, so it is rejected instead of being defaulted to
    // "published stable".
    draft: bool,
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseIndexAsset>,
}

#[derive(Deserialize)]
struct ReleaseIndexAsset {
    name: String,
    browser_download_url: String,
    /// API asset endpoint. It is the only route a private repository serves
    /// to an authenticated client, so it wins when the index provides it.
    #[serde(default)]
    url: String,
    #[serde(default)]
    size: u64,
}

impl ReleaseIndexAsset {
    /// Returns the preferred download route for this asset.
    fn download_url(&self) -> &str {
        if self.url.is_empty() {
            &self.browser_download_url
        } else {
            &self.url
        }
    }
}

/// Downloaded and verified asset inside a staging directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedAsset {
    /// Asset name.
    pub name: String,
    /// Artifact kind.
    pub kind: AssetKind,
    /// Absolute path of the staged copy.
    pub path: PathBuf,
    /// Verified SHA-256 digest.
    pub sha256: Sha256Digest,
}

/// Release that passed checksum, attestation and schema verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRelease {
    /// Verified version.
    pub version: ReleaseVersion,
    /// Verified channel.
    pub channel: ReleaseChannel,
    /// Directory with verified files and the staging manifest.
    pub directory: PathBuf,
    /// Verified assets.
    pub assets: Vec<StagedAsset>,
    /// Open handle that keeps staging prune away from this attempt.
    lock: Arc<StagingAttemptLock>,
}

impl StagedRelease {
    /// Returns the staged asset with the given name.
    #[must_use]
    pub fn asset(&self, name: &str) -> Option<&StagedAsset> {
        self.assets.iter().find(|asset| asset.name == name)
    }

    /// Returns the local path of the staged asset with the given name.
    #[must_use]
    pub fn asset_path(&self, name: &str) -> Option<&Path> {
        self.asset(name).map(|asset| asset.path.as_path())
    }

    /// Plans an update from the installed version to this release.
    ///
    /// The verified digests of this in-process release are carried into the
    /// plan, which is the only trust root install uses.
    pub fn plan(&self, current: ReleaseVersion) -> Result<UpdatePlan, UpdateError> {
        let verified = self
            .assets
            .iter()
            .map(|asset| (asset.name.clone(), asset.sha256))
            .collect();
        UpdatePlan::with_verified(current, self.version, self.directory.clone(), verified)
    }
}

struct Download {
    name: String,
    kind: AssetKind,
    body: Vec<u8>,
    digest: Sha256Digest,
}

/// GitHub Releases client with staged verification.
pub struct ReleaseClient<Transport: ReleaseTransport> {
    transport: Transport,
    latest_url: String,
}

impl<Transport: ReleaseTransport> ReleaseClient<Transport> {
    /// Creates a client for the configured stable release endpoint.
    pub fn new(transport: Transport) -> Self {
        Self {
            transport,
            latest_url: LATEST_STABLE_RELEASE_URL.to_owned(),
        }
    }

    /// Creates a client with an explicit release index URL.
    ///
    /// Tests use a placeholder endpoint so no request ever leaves the process.
    pub fn with_latest_url(transport: Transport, latest_url: impl Into<String>) -> Self {
        Self {
            transport,
            latest_url: latest_url.into(),
        }
    }

    /// Returns the transport for inspection in tests.
    #[must_use]
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Fetches the latest stable release manifest.
    ///
    /// Drafts and pre-releases are refused, the manifest version must equal the
    /// git tag, and every manifest asset must match an asset of the release
    /// index so the manifest cannot redirect the updater.
    pub fn latest_stable(&mut self) -> Result<ReleaseMetadata, UpdateError> {
        let url = self.latest_url.clone();
        let body = self.get_bytes(&url, Accept::Json, MAX_MANIFEST_BYTES)?;
        let index: ReleaseIndex = serde_json::from_slice(&body).map_err(|error| {
            UpdateError::Parse(format!("release index is not valid JSON: {error}"))
        })?;
        if index.draft || index.prerelease {
            return Err(UpdateError::NotStable {
                reason: "latest GitHub release is a draft or pre-release".to_owned(),
            });
        }
        let tag_version = ReleaseVersion::parse(&index.tag_name)?;
        let manifest = index
            .assets
            .iter()
            .find(|asset| asset.name == RELEASE_MANIFEST_ASSET)
            .ok_or_else(|| UpdateError::MissingAsset(RELEASE_MANIFEST_ASSET.to_owned()))?;
        let manifest_url = manifest.download_url().to_owned();
        check_release_asset_url(RELEASE_MANIFEST_ASSET, &manifest_url)?;

        let body = self.get_bytes(&manifest_url, Accept::OctetStream, MAX_MANIFEST_BYTES)?;
        let mut metadata = ReleaseMetadata::from_json(&body)?;
        if metadata.version != tag_version {
            return Err(UpdateError::VersionMismatch {
                manifest: metadata.version,
                tag: tag_version,
            });
        }
        for asset in &metadata.assets {
            let indexed = index
                .assets
                .iter()
                .find(|candidate| candidate.name == asset.name)
                .ok_or_else(|| UpdateError::MissingAsset(asset.name.clone()))?;
            if indexed.browser_download_url != asset.url {
                return Err(UpdateError::AssetUrlRejected {
                    name: asset.name.clone(),
                    url: asset.url.clone(),
                });
            }
            if indexed.size != 0 && asset.size != indexed.size {
                return Err(UpdateError::AssetSizeMismatch {
                    name: asset.name.clone(),
                    declared: indexed.size,
                    actual: asset.size,
                });
            }
        }
        // The signed manifest keeps the browser URLs, which a private
        // repository refuses to an authenticated client. Every download goes
        // through the release index instead: the route is the same asset by
        // name, and the signed digest still decides whether the bytes are the
        // right ones.
        for asset in &mut metadata.assets {
            if let Some(indexed) = index
                .assets
                .iter()
                .find(|candidate| candidate.name == asset.name)
            {
                asset.url = indexed.download_url().to_owned();
            }
        }
        metadata.validate()?;
        Ok(metadata)
    }

    /// Loads the latest stable GitHub release and parses `setup-release.json`.
    ///
    /// Drafts and pre-releases are refused, `setup-release.json` must be
    /// present, its version must match the git tag, and its single asset
    /// `AdaptiveDPI-Setup.exe` must match the release index.
    pub fn latest_stable_setup(&mut self) -> Result<SetupReleaseMetadata, UpdateError> {
        let url = self.latest_url.clone();
        let body = self.get_bytes(&url, Accept::Json, MAX_MANIFEST_BYTES)?;
        let index: ReleaseIndex = serde_json::from_slice(&body).map_err(|error| {
            UpdateError::Parse(format!("release index is not valid JSON: {error}"))
        })?;
        if index.draft || index.prerelease {
            return Err(UpdateError::NotStable {
                reason: "latest GitHub release is a draft or pre-release".to_owned(),
            });
        }
        let tag_version = ReleaseVersion::parse(&index.tag_name)?;
        let manifest = index
            .assets
            .iter()
            .find(|asset| asset.name == SETUP_MANIFEST_ASSET)
            .ok_or_else(|| UpdateError::MissingAsset(SETUP_MANIFEST_ASSET.to_owned()))?;
        let manifest_url = manifest.download_url().to_owned();
        check_release_asset_url(SETUP_MANIFEST_ASSET, &manifest_url)?;

        let body = self.get_bytes(&manifest_url, Accept::OctetStream, MAX_MANIFEST_BYTES)?;
        let mut metadata = SetupReleaseMetadata::from_json(&body)?;
        if metadata.version != tag_version {
            return Err(UpdateError::VersionMismatch {
                manifest: metadata.version,
                tag: tag_version,
            });
        }
        let indexed = index
            .assets
            .iter()
            .find(|candidate| candidate.name == SETUP_BINARY_ASSET)
            .ok_or_else(|| UpdateError::MissingAsset(SETUP_BINARY_ASSET.to_owned()))?;
        if indexed.browser_download_url != metadata.asset.url {
            return Err(UpdateError::AssetUrlRejected {
                name: metadata.asset.name.clone(),
                url: metadata.asset.url.clone(),
            });
        }
        if indexed.size != 0 && metadata.asset.size != indexed.size {
            return Err(UpdateError::AssetSizeMismatch {
                name: metadata.asset.name.clone(),
                declared: indexed.size,
                actual: metadata.asset.size,
            });
        }
        metadata.asset.url = indexed.download_url().to_owned();
        metadata.validate()?;
        Ok(metadata)
    }

    /// Verifies the attestation signature, downloads `AdaptiveDPI-Setup.exe`,
    /// verifies its size and SHA-256, and writes it atomically into `dest_dir`.
    ///
    /// The P-256 signature is always checked BEFORE downloading any bytes.
    pub fn download_verified_setup(
        &mut self,
        metadata: &SetupReleaseMetadata,
        trust: &dyn AttestationTrust,
        dest_dir: &Path,
    ) -> Result<PathBuf, UpdateError> {
        metadata.validate()?;
        metadata.verify_attestation(trust)?;

        validate_plain_local_dir(
            dest_dir,
            "setup update directory",
            DirPresence::MayBeCreated,
        )?;
        fs::create_dir_all(dest_dir).map_err(|error| io_error(dest_dir, error))?;
        let final_path = dest_dir.join(format!("AdaptiveDPI-Setup-v{}.exe", metadata.version));
        match fs::symlink_metadata(&final_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || is_reparse_point_meta(&meta) || !meta.is_file()
                {
                    return Err(UpdateError::Host(format!(
                        "setup destination {} must be a regular file",
                        final_path.display()
                    )));
                }
                let size_matches = metadata.asset.size == 0 || meta.len() == metadata.asset.size;
                if size_matches
                    && streaming_sha256_file(&final_path)
                        .is_ok_and(|digest| digest == metadata.sha256)
                {
                    return Ok(final_path);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&final_path, error)),
        }

        if metadata.asset.size > MAX_SETUP_ASSET_BYTES {
            return Err(UpdateError::ResponseTooLarge {
                url: metadata.asset.url.clone(),
                limit: usize::try_from(MAX_SETUP_ASSET_BYTES).unwrap_or(usize::MAX),
            });
        }
        let limit = usize::try_from(MAX_SETUP_ASSET_BYTES).unwrap_or(usize::MAX);
        let bytes = self.get_bytes(&metadata.asset.url, Accept::OctetStream, limit)?;
        let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if metadata.asset.size != 0 && actual_size != metadata.asset.size {
            return Err(UpdateError::AssetSizeMismatch {
                name: metadata.asset.name.clone(),
                declared: metadata.asset.size,
                actual: actual_size,
            });
        }
        let actual_digest = sha256(&bytes);
        if actual_digest != metadata.sha256 {
            return Err(UpdateError::ChecksumMismatch {
                name: metadata.asset.name.clone(),
                expected: metadata.sha256,
                actual: actual_digest,
            });
        }

        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_path = dest_dir.join(format!(
            ".AdaptiveDPI-Setup-v{}.{}.{nanos}.{sequence}.tmp",
            metadata.version,
            std::process::id()
        ));
        let mut temp_created = false;
        let write_result = (|| -> Result<(), UpdateError> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .map_err(|error| io_error(&temp_path, error))?;
            temp_created = true;
            file.write_all(&bytes)
                .map_err(|error| io_error(&temp_path, error))?;
            file.sync_all()
                .map_err(|error| io_error(&temp_path, error))?;
            drop(file);
            fs::rename(&temp_path, &final_path).map_err(|error| io_error(&final_path, error))?;
            Ok(())
        })();
        if let Err(err) = write_result {
            if temp_created {
                let _ = fs::remove_file(&temp_path);
            }
            return Err(err);
        }
        Ok(final_path)
    }

    /// Downloads, verifies and stages every asset of a release.
    ///
    /// Nothing is written before the attestation signature and all digests are
    /// verified, so a rejected release leaves the staging directory untouched.
    pub fn stage(
        &mut self,
        metadata: &ReleaseMetadata,
        staging_root: &Path,
        trust: &dyn AttestationTrust,
    ) -> Result<StagedRelease, UpdateError> {
        self.stage_inner(metadata, staging_root, trust, true)
    }

    /// Downloads, verifies and stages a release for handoff to the new CLI.
    ///
    /// Performs the same cryptographic and size checks as [`Self::stage`], but
    /// defers config schema parsing to the target CLI and writes `release.json`
    /// so the child process can re-verify the staged directory from scratch.
    pub fn stage_for_handoff(
        &mut self,
        metadata: &ReleaseMetadata,
        staging_root: &Path,
        trust: &dyn AttestationTrust,
    ) -> Result<StagedRelease, UpdateError> {
        self.stage_inner(metadata, staging_root, trust, false)
    }

    fn stage_inner(
        &mut self,
        metadata: &ReleaseMetadata,
        staging_root: &Path,
        trust: &dyn AttestationTrust,
        validate_configs: bool,
    ) -> Result<StagedRelease, UpdateError> {
        validate_plain_local_dir(staging_root, "staging root", DirPresence::MayBeCreated)?;
        metadata.validate()?;
        metadata.verify_attestation(trust)?;

        let mut downloads = Vec::with_capacity(metadata.assets.len());
        for asset in &metadata.assets {
            let kind = classify_asset(&asset.name)?;
            let response = self.get_bytes(&asset.url, Accept::OctetStream, MAX_ASSET_BYTES)?;
            let actual = u64::try_from(response.len()).unwrap_or(u64::MAX);
            if asset.size != actual {
                return Err(UpdateError::AssetSizeMismatch {
                    name: asset.name.clone(),
                    declared: asset.size,
                    actual,
                });
            }
            let digest = sha256(&response);
            let expected = metadata
                .checksums
                .get(&asset.name)
                .ok_or_else(|| UpdateError::MissingChecksum(asset.name.clone()))?;
            if *expected != digest {
                return Err(UpdateError::ChecksumMismatch {
                    name: asset.name.clone(),
                    expected: *expected,
                    actual: digest,
                });
            }
            downloads.push(Download {
                name: asset.name.clone(),
                kind,
                body: response,
                digest,
            });
        }

        if validate_configs {
            validate_config_assets(&downloads)?;
        }

        // Per-attempt directory: two updaters staging the same version never
        // share a path, so neither can remove or overwrite the other's files.
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let directory = staging_root.join(format!(
            "{}-{}-{sequence}-{stamp}",
            metadata.version,
            std::process::id()
        ));
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(|source| io_error(&directory, source))?;
        }
        fs::create_dir_all(&directory).map_err(|source| io_error(&directory, source))?;
        // Hold the attempt lock from creation to the end of the update: prune
        // must not delete a directory another updater is still using.
        let lock = StagingAttemptLock::acquire(&directory)?;

        let mut assets = Vec::with_capacity(downloads.len());
        let mut records = Vec::with_capacity(downloads.len());
        for download in downloads {
            let path = directory.join(&download.name);
            if let Err(error) = write_atomic(&path, &download.body) {
                // A failed attempt must not leave a partial directory behind:
                // prune keeps the newest attempts, so it would survive.
                drop(lock);
                let _ = fs::remove_dir_all(&directory);
                return Err(error);
            }
            records.push(StagedRecord {
                name: download.name.clone(),
                sha256: download.digest,
            });
            assets.push(StagedAsset {
                name: download.name,
                kind: download.kind,
                path,
                sha256: download.digest,
            });
        }
        let manifest = StagedManifest {
            version: metadata.version,
            channel: metadata.channel,
            assets: records,
        };
        let encoded = match serde_json::to_vec_pretty(&manifest) {
            Ok(encoded) => encoded,
            Err(error) => {
                drop(lock);
                let _ = fs::remove_dir_all(&directory);
                return Err(UpdateError::Parse(error.to_string()));
            }
        };
        if let Err(error) = write_atomic(&directory.join(STAGED_MANIFEST_FILE), &encoded) {
            drop(lock);
            let _ = fs::remove_dir_all(&directory);
            return Err(error);
        }
        if !validate_configs {
            let release_bytes = match metadata.to_json_bytes() {
                Ok(bytes) => bytes,
                Err(error) => {
                    drop(lock);
                    let _ = fs::remove_dir_all(&directory);
                    return Err(error);
                }
            };
            if let Err(error) = write_atomic(&directory.join(RELEASE_MANIFEST_FILE), &release_bytes)
            {
                drop(lock);
                let _ = fs::remove_dir_all(&directory);
                return Err(error);
            }
        }
        // Bounded staging: a crashed updater must not leave an unbounded pile of
        // attempt directories next to the install root. The newest attempts,
        // including this one, stay available for resume and diagnostics.
        prune_staging_directories(staging_root, MAX_STAGED_DIRECTORIES);

        Ok(StagedRelease {
            version: metadata.version,
            channel: metadata.channel,
            directory,
            assets,
            lock: Arc::new(lock),
        })
    }

    fn get_bytes(
        &mut self,
        url: &str,
        accept: Accept,
        limit: usize,
    ) -> Result<Vec<u8>, UpdateError> {
        let request = match accept {
            Accept::Json => HttpRequest::get(url),
            Accept::OctetStream => HttpRequest::asset(url),
        };
        let response = self.transport.get(&request)?;
        if response.status != 200 {
            return Err(UpdateError::HttpStatus {
                url: url.to_owned(),
                status: response.status,
            });
        }
        if response.body.len() > limit {
            return Err(UpdateError::ResponseTooLarge {
                url: url.to_owned(),
                limit,
            });
        }
        Ok(response.body)
    }
}

/// Validates a URL the updater may request over HTTPS.
///
/// The check is portable and pure, so release-asset validation and the real
/// HTTPS transport use the same rules and a request is refused before any
/// socket or WinHTTP handle exists. Accepted URLs are exactly:
///
/// * LATEST_STABLE_RELEASE_URL, the pinned release index endpoint;
/// * an asset below the pinned github.com release-download path of
///   RELEASE_REPOSITORY;
/// * an HTTPS URL on the deliberate GitHub object host.
///
/// Everything else is refused, including userinfo, fragments, any explicit
/// port (the transport only speaks implicit port 443), control characters,
/// backslashes and unknown hosts.
pub fn validate_release_transport_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("url is empty".to_owned());
    }
    if url.len() > MAX_TRANSPORT_URL_BYTES {
        return Err(format!(
            "url is longer than {MAX_TRANSPORT_URL_BYTES} bytes"
        ));
    }
    if url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err("url contains a control character or backslash".to_owned());
    }
    if url.contains('#') {
        return Err("url fragment is not allowed".to_owned());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https is allowed".to_owned())?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = &rest[authority_end..];
    if authority.is_empty() {
        return Err("url has no host".to_owned());
    }
    if authority.contains('@') {
        return Err("url userinfo is not allowed".to_owned());
    }
    if authority.contains(':') || authority.starts_with('[') || authority.ends_with(']') {
        return Err("url must not carry an explicit port or an IP literal".to_owned());
    }
    if path.is_empty() || !path.starts_with('/') {
        return Err("url has no absolute path".to_owned());
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("url path must not contain dot segments".to_owned());
    }
    let lowered_path = path_only.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c"]
        .iter()
        .any(|encoded| lowered_path.contains(encoded))
    {
        return Err("url path must not contain percent-encoded dots or separators".to_owned());
    }

    if authority.eq_ignore_ascii_case(RELEASE_INDEX_HOST) {
        if url == LATEST_STABLE_RELEASE_URL || is_release_asset_api_path(path_only) {
            return Ok(());
        }
        return Err(format!(
            "{RELEASE_INDEX_HOST} is only allowed for the pinned latest-release endpoint and its release assets"
        ));
    }
    if !ALLOWED_ASSET_HOSTS
        .iter()
        .any(|allowed| authority.eq_ignore_ascii_case(allowed))
    {
        return Err(format!("host {authority} is not a GitHub release host"));
    }
    if authority.eq_ignore_ascii_case("github.com")
        && !path.starts_with(GITHUB_RELEASE_DOWNLOAD_PATH)
    {
        return Err("path is not the pinned AdaptiveDPI release download path".to_owned());
    }
    Ok(())
}

/// Returns true for the asset route of the pinned repository:
/// `/repos/RELEASE_REPOSITORY/releases/assets/<digits>`.
fn is_release_asset_api_path(path: &str) -> bool {
    let prefix = format!("/repos/{RELEASE_REPOSITORY}/releases/assets/");
    path.strip_prefix(&prefix)
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}

fn check_release_asset_url(name: &str, url: &str) -> Result<(), UpdateError> {
    let rejected = |reason: &str| UpdateError::AssetUrlRejected {
        name: name.to_owned(),
        url: format!("{url} ({reason})"),
    };
    validate_release_transport_url(url).map_err(|reason| rejected(&reason))?;
    if url == LATEST_STABLE_RELEASE_URL {
        return Err(rejected("the release index endpoint is not an asset URL"));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedRecord {
    name: String,
    sha256: Sha256Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedManifest {
    version: ReleaseVersion,
    channel: ReleaseChannel,
    assets: Vec<StagedRecord>,
}

fn validate_config_assets(downloads: &[Download]) -> Result<(), UpdateError> {
    let mut service = None;
    let mut domains = None;
    let mut strategies = None;
    for download in downloads {
        match download.kind {
            AssetKind::ServiceConfig => service = Some(download),
            AssetKind::Domains => domains = Some(download),
            AssetKind::Strategies => strategies = Some(download),
            AssetKind::ServiceExecutable | AssetKind::CliExecutable | AssetKind::VerifierScript => {
            }
        }
    }

    if let Some(download) = strategies {
        let file: StrategiesFile = parse_document("strategies.toml", &download.body)?;
        if file.version != SCHEMA_VERSION {
            return Err(UpdateError::InvalidConfig(format!(
                "strategies.toml declares schema version {} instead of {SCHEMA_VERSION}",
                file.version
            )));
        }
    }
    if let Some(download) = domains {
        let file: DomainsFile = parse_document("domains.toml", &download.body)?;
        if file.version != SCHEMA_VERSION {
            return Err(UpdateError::InvalidConfig(format!(
                "domains.toml declares schema version {} instead of {SCHEMA_VERSION}",
                file.version
            )));
        }
    }
    if let Some(download) = service {
        // Same migration as the config store: a legacy service document
        // without a version field defaults to the current schema, everything
        // else is rejected instead of guessed.
        let text = document_text(SERVICE_FILE, &download.body)?;
        let (file, _warnings) = migrate_service_toml(text)
            .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
        if file.version != SCHEMA_VERSION {
            return Err(UpdateError::InvalidConfig(format!(
                "service.toml declares schema version {} instead of {SCHEMA_VERSION}",
                file.version
            )));
        }
    }

    if let (Some(service), Some(domains), Some(strategies)) = (service, domains, strategies) {
        let bundle = ConfigBundle::from_toml_strs(
            document_text("service.toml", &service.body)?,
            document_text("domains.toml", &domains.body)?,
            document_text("strategies.toml", &strategies.body)?,
        )
        .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
        adpi_config::validate_bundle(&bundle)
            .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
    }
    Ok(())
}

fn document_text<'a>(name: &str, body: &'a [u8]) -> Result<&'a str, UpdateError> {
    std::str::from_utf8(body)
        .map_err(|error| UpdateError::InvalidConfig(format!("{name} is not UTF-8: {error}")))
}

fn parse_document<T: DeserializeOwned>(name: &str, body: &[u8]) -> Result<T, UpdateError> {
    toml::from_str(document_text(name, body)?)
        .map_err(|error| UpdateError::InvalidConfig(format!("{name} is not valid TOML: {error}")))
}

/// Staged update from the installed version to the released one.
///
/// The plan is intentionally serialize-only: verified digests live in memory
/// and are never persisted or accepted from disk, so a restored plan cannot
/// claim trust it did not earn in this process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UpdatePlan {
    /// Version currently installed.
    pub current: ReleaseVersion,
    /// Version that must be installed.
    pub target: ReleaseVersion,
    /// Directory with staged assets.
    pub staged_path: PathBuf,
    /// Digests verified in this process; the trust root for install.
    ///
    /// The staged directory and its staged.json are attacker-writable, so they
    /// are never consulted for trust. A plan without digests cannot install.
    /// The map is not serialized.
    #[serde(skip)]
    verified: BTreeMap<String, Sha256Digest>,
}

impl UpdatePlan {
    /// Creates a plan without verified digests.
    ///
    /// Such a plan is only useful for the idempotent no-op path: install
    /// refuses it with VerifiedDigestsMissing.
    pub fn new(
        current: ReleaseVersion,
        target: ReleaseVersion,
        staged_path: impl Into<PathBuf>,
    ) -> Result<Self, UpdateError> {
        Self::build(current, target, staged_path, BTreeMap::new())
    }

    /// Creates a plan that carries the digests verified in this process.
    pub fn with_verified(
        current: ReleaseVersion,
        target: ReleaseVersion,
        staged_path: impl Into<PathBuf>,
        verified: BTreeMap<String, Sha256Digest>,
    ) -> Result<Self, UpdateError> {
        Self::build(current, target, staged_path, verified)
    }

    fn build(
        current: ReleaseVersion,
        target: ReleaseVersion,
        staged_path: impl Into<PathBuf>,
        verified: BTreeMap<String, Sha256Digest>,
    ) -> Result<Self, UpdateError> {
        if target < current {
            return Err(UpdateError::Downgrade { current, target });
        }
        Ok(Self {
            current,
            target,
            staged_path: staged_path.into(),
            verified,
        })
    }

    /// Returns the verified digest of a staged asset.
    #[must_use]
    pub fn verified_digest(&self, name: &str) -> Option<&Sha256Digest> {
        self.verified.get(name)
    }

    /// Returns true when the target is already installed.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.current == self.target
    }
}

/// Outcome of one update run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    /// Target version is already installed; nothing was changed.
    UpToDate,
    /// New version installed and passed its self-test.
    Installed,
    /// New version failed and the previous version was restored.
    RolledBack,
    /// Restore failed; the update needs operator attention.
    RollbackFailed,
}

/// What happened to the previous version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RollbackOutcome {
    /// Rollback was not required.
    NotNeeded,
    /// Previous version restored and restarted.
    Restored {
        /// Restored version.
        version: ReleaseVersion,
        /// Failure that forced the rollback.
        reason: String,
    },
    /// Restore failed; the install root may be inconsistent.
    Failed {
        /// Failure that forced the rollback.
        reason: String,
        /// Failure of the rollback itself.
        error: String,
    },
}

/// Result of an update attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    /// Final status.
    pub status: UpdateStatus,
    /// Version that was installed before the attempt.
    pub previous_version: ReleaseVersion,
    /// Version believed to be installed after the attempt.
    pub installed_version: ReleaseVersion,
    /// Rollback detail.
    pub rollback: RollbackOutcome,
}

/// Installed version recorded in the install root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallState {
    /// Installed version.
    pub version: ReleaseVersion,
    /// Channel the installed version came from.
    pub channel: ReleaseChannel,
}

/// Steps the updater needs from the installation.
///
/// The real adapter is ServiceUpdateHost; tests inject a recording host so no
/// service control and no real file is touched.
pub trait UpdateHost {
    /// Locks and validates the installation before changing service state.
    fn prepare(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Persists lifecycle intent before the first service mutation.
    fn begin_update(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Clears the intent after a verified commit or rollback.
    fn finish_update(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Clears intent only if the original service state is confirmed.
    fn cancel_if_unchanged(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Restores the original lifecycle after the previous version passes its test.
    fn finish_rollback(&mut self) -> Result<(), UpdateError> {
        self.leave_maintenance()
    }
    /// Switches the service into maintenance direct mode.
    fn enter_maintenance(&mut self) -> Result<(), UpdateError>;
    /// Stops the service.
    fn stop_service(&mut self) -> Result<(), UpdateError>;
    /// Replaces own executable and configuration from the staged directory.
    fn install_release(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError>;
    /// Starts the installed service.
    fn start_service(&mut self) -> Result<(), UpdateError>;
    /// Runs the post-start self-test of the installed version.
    fn self_test(&mut self, version: &ReleaseVersion) -> Result<(), UpdateError>;
    /// Restores the previous version from its backup.
    fn restore_previous(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError>;
    /// Leaves maintenance mode after a successful commit.
    fn leave_maintenance(&mut self) -> Result<(), UpdateError>;
    /// Drops the rollback backup after a committed update.
    ///
    /// The default keeps hosts without file state unchanged. A leftover backup
    /// is safe, so a commit failure never turns an installed update into an
    /// error; it is reported by the next run instead. Once committed, the
    /// automatic rollback copy is gone and manual rollback relies on an
    /// operator-made LKG backup.
    fn commit(&mut self) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Records that a rollback of this plan has started.
    ///
    /// The default is a no-op for hosts without file state. The real host
    /// writes a marker inside the backup so a later update can tell a pending
    /// rollback from a backup that only `commit` failed to delete.
    fn mark_rollback_pending(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Clears that marker after a successful restore and start.
    fn clear_rollback_pending(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        Ok(())
    }
    /// Best-effort hook run after `commit` succeeds to synchronize external
    /// installation metadata (such as the Windows Uninstall `DisplayVersion`).
    ///
    /// A failure here must never turn a committed, self-tested update into a
    /// failed update.
    fn record_installed_version(&mut self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
        Ok(())
    }
}

/// Runs the update state machine.
///
/// maintenance -> stop -> install -> start -> self-test -> commit. A failure
/// after the stop step stops the new version, restores the previous one and
/// starts it again. The report is returned even when the rollback fails, so the
/// caller can surface the broken state instead of hiding it.
pub fn apply_update<Host: UpdateHost>(
    host: &mut Host,
    plan: &UpdatePlan,
) -> Result<UpdateReport, UpdateError> {
    host.prepare(plan)?;
    if plan.is_current() {
        return Ok(UpdateReport {
            status: UpdateStatus::UpToDate,
            previous_version: plan.current,
            installed_version: plan.current,
            rollback: RollbackOutcome::NotNeeded,
        });
    }

    host.begin_update(plan)?;
    if let Err(error) = host.enter_maintenance() {
        return match host.cancel_if_unchanged() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(UpdateError::Host(format!(
                "{error}; intent retained: {cleanup}"
            ))),
        };
    }
    if let Err(error) = host.stop_service() {
        let cleanup = host
            .leave_maintenance()
            .and_then(|()| host.cancel_if_unchanged());
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(UpdateError::Host(format!(
                "{error}; intent retained: {cleanup}"
            ))),
        };
    }
    if let Err(error) = host.install_release(plan) {
        return Ok(rollback(host, plan, error));
    }
    if let Err(error) = host.start_service() {
        return Ok(rollback(host, plan, error));
    }
    if let Err(error) = host.self_test(&plan.target) {
        return Ok(rollback(host, plan, error));
    }

    let report = UpdateReport {
        status: UpdateStatus::Installed,
        previous_version: plan.current,
        installed_version: plan.target,
        rollback: RollbackOutcome::NotNeeded,
    };
    if let Err(error) = host.leave_maintenance() {
        // The files are installed and self-tested; only the lifecycle step
        // failed. Keep the report so the caller sees the committed version.
        return Err(UpdateError::MaintenanceNotRestored {
            report: Box::new(report),
            error: error.to_string(),
        });
    }
    // The durable marker must be cleared before reporting success.
    host.commit().map_err(|error| {
        UpdateError::Host(format!(
            "installed and tested {}, but commit failed: {error}",
            plan.target
        ))
    })?;
    // Keep Add/Remove Programs DisplayVersion aligned with the committed binary.
    // Best-effort: never turn an already committed update into a failure.
    let _ = host.record_installed_version(&plan.target);
    host.finish_update()?;
    Ok(report)
}

fn rollback<Host: UpdateHost>(
    host: &mut Host,
    plan: &UpdatePlan,
    cause: UpdateError,
) -> UpdateReport {
    let reason = cause.to_string();
    // A marker that cannot be written is not silently lost: it is named in
    // every failure outcome, because the next run could otherwise pass on a
    // mixed root.
    let marker_note = host
        .mark_rollback_pending(plan)
        .err()
        .map(|error| format!("; the rollback marker could not be written: {error}"))
        .unwrap_or_default();
    if let Err(stop_error) = host.stop_service() {
        // A running service may still be using the files. Leave the backup
        // and marker intact until an operator can confirm it has stopped.
        let error = format!("the service did not stop ({stop_error}); restore was not attempted");
        return UpdateReport {
            status: UpdateStatus::RollbackFailed,
            previous_version: plan.current,
            installed_version: plan.target,
            rollback: RollbackOutcome::Failed {
                reason,
                error: format!("{error}{marker_note}"),
            },
        };
    }
    match host.restore_previous(plan) {
        Ok(()) => match host.start_service() {
            Ok(()) => {
                if let Err(error) = host.self_test(&plan.current) {
                    return UpdateReport {
                        status: UpdateStatus::RollbackFailed,
                        previous_version: plan.current,
                        installed_version: plan.current,
                        rollback: RollbackOutcome::Failed {
                            reason,
                            error: format!(
                                "previous version failed self-test: {error}{marker_note}"
                            ),
                        },
                    };
                }
                if let Err(error) = host
                    .finish_rollback()
                    .and_then(|()| host.clear_rollback_pending(plan))
                    .and_then(|()| host.finish_update())
                {
                    return UpdateReport {
                        status: UpdateStatus::RollbackFailed,
                        previous_version: plan.current,
                        installed_version: plan.current,
                        rollback: RollbackOutcome::Failed {
                            reason,
                            error: format!("rollback finalization failed: {error}{marker_note}"),
                        },
                    };
                }
                UpdateReport {
                    status: UpdateStatus::RolledBack,
                    previous_version: plan.current,
                    installed_version: plan.current,
                    rollback: RollbackOutcome::Restored {
                        version: plan.current,
                        reason: format!("{reason}{marker_note}"),
                    },
                }
            }
            Err(error) => UpdateReport {
                status: UpdateStatus::RollbackFailed,
                previous_version: plan.current,
                installed_version: plan.current,
                rollback: RollbackOutcome::Failed {
                    reason,
                    error: format!(
                        "previous version restored but failed to start: {error}{marker_note}"
                    ),
                },
            },
        },
        Err(error) => UpdateReport {
            status: UpdateStatus::RollbackFailed,
            previous_version: plan.current,
            installed_version: plan.target,
            rollback: RollbackOutcome::Failed {
                reason,
                error: format!("{error}{marker_note}"),
            },
        },
    }
}

struct InstallBackup {
    directory: PathBuf,
    existed: Vec<String>,
    installed: Vec<String>,
    previous_state: Option<Vec<u8>>,
    /// Running image that was renamed aside, with the asset name it belongs to.
    self_image_old: Option<(String, PathBuf)>,
    data_backup: Option<DataRootBackup>,
    managed_record: Option<(PathBuf, Vec<u8>)>,
}

struct DataRootBackup {
    data_root: PathBuf,
    backup_dir: PathBuf,
    entries: Vec<DataBackupEntry>,
}

struct DataBackupEntry {
    name: String,
    existed: bool,
    written: Option<Sha256Digest>,
}

/// Internal failure injected into the file installer.
///
/// Test seam only. It is compiled in every profile so debug and release test
/// runs keep the same coverage, but production code never constructs it: the
/// installer only consults the explicitly injected list, so a variant has no
/// effect unless a test first calls InstallRoot::inject_fault.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallFault {
    /// Interrupt preparation of a backup before copying an asset.
    BackupAsset(String),
    /// Fail the atomic write of this asset.
    WriteAsset(String),
    /// Fail copying this asset back from the rollback backup.
    RestoreAsset(String),
    /// Fail renaming the running image out of the way.
    RunningImageRename(String),
}

/// Shared installer and updater lock.
pub use adpi_win::update_lock::UpdateLock;

/// File-backed install root for own artifacts.
///
/// The installer copies staged files into one flat install root, keeps the
/// replaced files under UPDATE_BACKUP_DIR and records the installed version in
/// INSTALL_STATE_FILE. Payload is verified against the digests carried by the
/// in-process plan; staged.json and the staged directory are untrusted resume
/// metadata. A create-new lock file in the root admits one updater at a time.
///
/// Windows cannot overwrite a running executable, so a plan that replaces the
/// current process image renames that image to a unique old path first. If the
/// rename is refused the install fails closed with SelfUpdateRequiresRestart
/// before any installed file is modified.
pub struct InstallRoot {
    root: PathBuf,
    data_root: Option<PathBuf>,
    backup: Option<InstallBackup>,
    lock: Option<UpdateLock>,
    lifecycle_intent: Option<Vec<u8>>,
    running_image: Option<PathBuf>,
    /// Faults injected by tests; always empty in production.
    faults: Vec<InstallFault>,
}

impl InstallRoot {
    /// Opens an install root; the directory is created on the first install.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            data_root: None,
            backup: None,
            lock: None,
            lifecycle_intent: None,
            running_image: std::env::current_exe().ok(),
            faults: Vec::new(),
        }
    }

    /// Configures the data root (`%ProgramData%\AdaptiveDPI`) where release
    /// configuration documents are delivered while preserving user `service.toml`.
    #[must_use]
    pub fn with_data_root(mut self, data_root: impl Into<PathBuf>) -> Self {
        self.data_root = Some(data_root.into());
        self
    }

    /// Overrides the running image that self-update handling protects.
    ///
    /// Tests point this at the staged `adpi-cli.exe` they created; the CLI
    /// keeps the default current_exe.
    #[must_use]
    pub fn with_running_image(mut self, path: impl Into<PathBuf>) -> Self {
        self.running_image = Some(path.into());
        self
    }

    /// Injects one internal failure for tests.
    ///
    /// Test seam, compiled in every profile so debug and release test runs keep
    /// the same coverage. It has no effect unless a test explicitly calls it:
    /// production code never does and the injected list starts empty.
    #[doc(hidden)]
    pub fn inject_fault(&mut self, fault: InstallFault) {
        self.faults.push(fault);
    }

    /// Returns the install root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns true while a rollback backup is available.
    #[must_use]
    pub fn has_backup(&self) -> bool {
        self.backup.is_some()
    }

    /// Returns the lock file path of this install root.
    #[must_use]
    pub fn update_lock_path(&self) -> PathBuf {
        self.root.join(UPDATE_LOCK_FILE)
    }

    /// Returns true while this installer owns the update lock.
    #[must_use]
    pub fn holds_update_lock(&self) -> bool {
        self.lock.is_some()
    }

    /// Acquires the cross-process update lock.
    ///
    /// The lock is a create-new file in the install root and is held until the
    /// installer is dropped, which keeps it through self-test and rollback. A
    /// second updater fails closed; a stale lock must be removed by the
    /// operator after confirming that no updater is running.
    pub fn acquire_update_lock(&mut self) -> Result<(), UpdateError> {
        if self.lock.is_some() {
            return Ok(());
        }
        validate_plain_local_dir(&self.root, "install root", DirPresence::MayBeCreated)?;
        fs::create_dir_all(&self.root).map_err(|source| io_error(&self.root, source))?;
        let path = self.update_lock_path();
        match UpdateLock::acquire(&self.root) {
            Ok(lock) => {
                self.lock = Some(lock);
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(UpdateError::UpdateBusy { path })
            }
            Err(error) => Err(io_error(&path, error)),
        }
    }
    /// Reads the recorded installed version.
    pub fn installed_state(&self) -> Result<Option<InstallState>, UpdateError> {
        let path = self.root.join(INSTALL_STATE_FILE);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(parse_install_state(&path, &bytes)?)),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(io_error(&path, source)),
        }
    }

    /// Resolves the managed installer record and the legacy updater state.
    /// Conflicting records require repair before an update can proceed.
    pub fn effective_installed_version(&self) -> Result<Option<ReleaseVersion>, UpdateError> {
        self.recorded_version(false)
    }

    fn recorded_version(
        &self,
        require_managed: bool,
    ) -> Result<Option<ReleaseVersion>, UpdateError> {
        use adpi_win::installer::{
            read_installation_version, InstallationVersion, InstallationVersionError,
        };

        let version =
            read_installation_version(&self.root, self.data_root.as_deref()).map_err(|error| {
                match error {
                    InstallationVersionError::InvalidLegacy(detail) => UpdateError::Parse(detail),
                    InstallationVersionError::RecoveryRequired(detail) => {
                        UpdateError::Host(format!("RecoveryRequired: {detail}"))
                    }
                }
            })?;
        if require_managed && !matches!(version, Some(InstallationVersion::Managed(_))) {
            return Err(UpdateError::Host(
                "recovery requires a verified managed installation record".to_owned(),
            ));
        }
        Ok(version.map(|version| match version {
            InstallationVersion::Managed([a, b, c]) | InstallationVersion::Legacy([a, b, c]) => {
                ReleaseVersion::new(a, b, c)
            }
        }))
    }

    /// Refuses to update while a rollback marker is pending.
    ///
    /// A marker inside a backup means the last attempt neither committed nor
    /// restored: the root may mix versions and answering "up to date" would
    /// hide that forever. A leftover backup without a marker is harmless and
    /// pruned by the next run.
    pub fn ensure_no_pending_rollback(&self) -> Result<(), UpdateError> {
        let lifecycle = self.root.join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        match fs::symlink_metadata(&lifecycle) {
            Ok(metadata) if metadata.is_file() && !is_reparse_metadata(&metadata)
                && self.lifecycle_intent.is_some() => {
                let bytes = fs::read(&lifecycle).map_err(|error| io_error(&lifecycle, error))?;
                if self.lifecycle_intent.as_deref() != Some(bytes.as_slice()) {
                    return Err(UpdateError::Host(format!("update lifecycle intent changed at {}", lifecycle.display())));
                }
            }
            Ok(_) => return Err(UpdateError::Host(format!(
                "an interrupted update lifecycle remains at {}; inspect the service and installation before retrying",
                lifecycle.display()
            ))),
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.lifecycle_intent.is_none() => {}
            Err(error) => return Err(io_error(&lifecycle, error)),
        }
        let setup = self.root.join(".setup-recovery");
        match fs::symlink_metadata(&setup) {
            Ok(_) => {
                return Err(UpdateError::Host(format!(
                    "an interrupted setup transaction remains at {}; recover it before updating",
                    setup.display()
                )))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&setup, error)),
        }
        let root = self.root.join(UPDATE_BACKUP_DIR);
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error(&root, error)),
        };
        // Scan every backup, not only the recorded version: an install that
        // failed before install.json advanced leaves its marker under the
        // target version while the state still names the old one.
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&root, error))?;
            let backup = entry.path();
            match fs::symlink_metadata(&backup) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&backup, error)),
            }
            let marker = backup.join(ROLLBACK_PENDING_MARKER);
            match fs::symlink_metadata(&marker) {
                Ok(metadata) if metadata.is_file() => {}
                // A marker that is not a regular file is still a marker: fail
                // closed rather than delete a root through it.
                Ok(_) => {
                    return Err(UpdateError::Host(format!(
                        "{} exists but is not a regular file; inspect it manually",
                        marker.display()
                    )))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&marker, error)),
            }
            let name = entry.file_name();
            let version = ReleaseVersion::parse(&name.to_string_lossy()).ok();
            // Never fail open on a marked backup: without a version the
            // restore command cannot be named, but the marker must still stop
            // the update.
            let Some(version) = version else {
                return Err(UpdateError::Host(format!(
                    "a rollback marker exists in {} but the directory is not a version; inspect it manually before updating",
                    backup.display()
                )));
            };
            return Err(UpdateError::PendingRollback { version, backup });
        }
        Ok(())
    }

    /// Replaces own artifacts with the staged release.
    ///
    /// Payload is verified against the digests carried by the in-process plan,
    /// so a staged directory rewritten after stage() cannot be installed.
    /// staged.json is read only as untrusted resume metadata and never supplies
    /// a digest. The recorded install state is re-read under the lock, so a plan
    /// built before another process installed a version cannot silently
    /// downgrade or skip an installation.
    pub fn install(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        validate_plain_local_dir(&self.root, "install root", DirPresence::MayBeCreated)?;
        self.acquire_update_lock()?;
        self.ensure_no_pending_rollback()?;
        if plan.verified.is_empty() {
            return Err(UpdateError::VerifiedDigestsMissing);
        }

        // Untrusted resume metadata: used only to detect a stale directory.
        if let Some(manifest) = read_staged_manifest(&plan.staged_path)? {
            if manifest.version != plan.target {
                return Err(UpdateError::StagedVersionMismatch {
                    staged: manifest.version,
                    target: plan.target,
                });
            }
        }

        let mut verified = Vec::with_capacity(plan.verified.len());
        for (name, expected) in &plan.verified {
            classify_asset(name)?;
            let path = plan.staged_path.join(name);
            let body = fs::read(&path).map_err(|source| io_error(&path, source))?;
            let digest = sha256(&body);
            if digest != *expected {
                return Err(UpdateError::ChecksumMismatch {
                    name: name.clone(),
                    expected: *expected,
                    actual: digest,
                });
            }
            verified.push((name.clone(), body));
        }
        reject_unrecorded_files(&plan.staged_path, plan)?;

        let state_path = self.root.join(INSTALL_STATE_FILE);
        // Missing state is normal; unreadable or corrupt state is not, because
        // rollback would silently restore or drop an install record it cannot
        // interpret.
        let previous_state = read_previous_install_state(&state_path)?;
        let effective = self.effective_installed_version()?;
        if let Some(recorded) = effective {
            if recorded > plan.target {
                return Err(UpdateError::Downgrade {
                    current: recorded,
                    target: plan.target,
                });
            }
            if recorded != plan.current {
                return Err(UpdateError::StaleInstallState {
                    planned: plan.current,
                    recorded,
                });
            }
        }
        let managed_record = if let Some(data_root) = self.data_root.as_ref() {
            let path = data_root.join(INSTALL_STATE_FILE);
            match fs::read(&path) {
                Ok(bytes) => Some((path, bytes)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(io_error(&path, error)),
            }
        } else {
            None
        };
        // Re-read the record under the lock: the plan may have been built
        // before another updater moved the install root.
        if let Some(bytes) = previous_state.as_deref() {
            let recorded = parse_install_state(&state_path, bytes)?;
            if recorded.version > plan.target {
                return Err(UpdateError::Downgrade {
                    current: recorded.version,
                    target: plan.target,
                });
            }
            if recorded.version != plan.current {
                return Err(UpdateError::StaleInstallState {
                    planned: plan.current,
                    recorded: recorded.version,
                });
            }
        }

        let mut install_assets: Vec<(String, Vec<u8>)> = Vec::new();
        let mut config_assets: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (name, body) in verified {
            if self.data_root.is_some()
                && matches!(name.as_str(), SERVICE_FILE | DOMAINS_FILE | STRATEGIES_FILE)
            {
                config_assets.insert(name, body);
            } else {
                install_assets.push((name, body));
            }
        }

        let prepared_data = if let Some(data_root) = self.data_root.as_deref() {
            Some(prepare_data_root_update(data_root, &config_assets)?)
        } else {
            None
        };

        fs::create_dir_all(&self.root).map_err(|source| io_error(&self.root, source))?;
        self.prune_old_images();
        let backup_root = self.root.join(UPDATE_BACKUP_DIR);
        validate_plain_local_dir(&backup_root, "backup root", DirPresence::MayBeCreated)?;
        fs::create_dir_all(&backup_root).map_err(|source| io_error(&backup_root, source))?;
        let backup_dir = backup_root.join(plan.target.to_string());
        // Never reuse a previous transaction's directory. It may contain the
        // only remaining copy of an earlier installation, even without a marker.
        match fs::create_dir(&backup_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(UpdateError::Host(format!(
                    "backup already exists at {}; preserve it and inspect before retrying",
                    backup_dir.display()
                )));
            }
            Err(error) => return Err(io_error(&backup_dir, error)),
        }
        let backup_preexisted = false;
        // Publish the marker before copying any backup files. An interrupted
        // backup is incomplete and must not be pruned or reused as an orphan.
        let marker = backup_dir.join(ROLLBACK_PENDING_MARKER);
        write_atomic(
            &marker,
            format!("update {} -> {} pending\n", plan.current, plan.target).as_bytes(),
        )?;

        let mut existed = Vec::new();
        for (name, _) in &install_assets {
            if self.take_fault(&InstallFault::BackupAsset(name.clone())) {
                return Err(UpdateError::Io {
                    path: backup_dir.join(name),
                    message: "injected backup interruption".to_owned(),
                });
            }
            let target = self.root.join(name);
            if target.is_file() {
                let backup = backup_dir.join(name);
                fs::copy(&target, &backup).map_err(|source| io_error(&target, source))?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&backup)
                    .and_then(|file| file.sync_all())
                    .map_err(|source| io_error(&backup, source))?;
                existed.push(name.clone());
            }
        }

        // Back up data before any installed image is moved. Publish the
        // pending marker before the first mutation, including a running-image
        // rename. An interrupted process must never report the root current.
        let data_backup = if let Some(prepared) = prepared_data.as_ref() {
            Some(backup_data_root(prepared, &backup_dir.join("data"))?)
        } else {
            None
        };
        if let Some(bytes) = previous_state.as_ref() {
            write_atomic(&backup_dir.join("previous-update-state.json"), bytes)?;
        }
        if let Some((_, bytes)) = managed_record.as_ref() {
            write_atomic(&backup_dir.join("previous-installer-record.json"), bytes)?;
        }
        let recovery = serde_json::json!({
            "current": plan.current,
            "target": plan.target,
            "installed": install_assets.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            "existed": existed,
            "previous_update_state": previous_state.is_some(),
            "previous_installer_record": managed_record.is_some(),
            "data_entries": data_backup.as_ref().map(|backup| backup.entries.iter()
                .map(|entry| serde_json::json!({"name": entry.name, "existed": entry.existed, "written": entry.written}))
                .collect::<Vec<_>>()),
        });
        write_atomic(
            &backup_dir.join("recovery.json"),
            recovery.to_string().as_bytes(),
        )?;

        // A running image cannot be overwritten in place on Windows, but it can
        // be renamed. Move it aside before the new file is written and fail
        // closed without modifying any installed file if Windows refuses.
        let mut self_image_old = None;
        for (name, _) in &install_assets {
            let target = self.root.join(name);
            if !is_running_image(&target, self.running_image.as_deref()) {
                continue;
            }
            if self.take_fault(&InstallFault::RunningImageRename(name.clone())) {
                discard_unmodified_backup(&backup_dir, backup_preexisted)?;
                return Err(UpdateError::SelfUpdateRequiresRestart {
                    path: target,
                    message: "injected rename failure".to_owned(),
                });
            }
            let old = old_image_path(&self.root, name);
            match fs::rename(&target, &old) {
                Ok(()) => self_image_old = Some((name.clone(), old)),
                Err(source) => {
                    discard_unmodified_backup(&backup_dir, backup_preexisted)?;
                    return Err(UpdateError::SelfUpdateRequiresRestart {
                        path: target,
                        message: source.to_string(),
                    });
                }
            }
        }

        let installed: Vec<String> = install_assets
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        self.backup = Some(InstallBackup {
            directory: backup_dir,
            existed,
            installed,
            previous_state,
            self_image_old,
            data_backup,
            managed_record,
        });

        let mut failure = None;
        for (name, body) in &install_assets {
            if self.take_fault(&InstallFault::WriteAsset(name.clone())) {
                failure = Some(UpdateError::Io {
                    path: self.root.join(name),
                    message: "injected write failure".to_owned(),
                });
                break;
            }
            if let Err(error) = write_atomic(&self.root.join(name), body) {
                failure = Some(error);
                break;
            }
        }
        if failure.is_none() {
            if let Some(prepared) = prepared_data {
                let sync_active = prepared.sync_active;
                match apply_data_root_update(prepared) {
                    Ok(()) if sync_active => {
                        if let Some(backup) = self
                            .backup
                            .as_mut()
                            .and_then(|backup| backup.data_backup.as_mut())
                        {
                            let path = backup.data_root.join(ACTIVE_FILE_NAME);
                            match fs::read(&path) {
                                Ok(bytes) => {
                                    if let Some(entry) = backup
                                        .entries
                                        .iter_mut()
                                        .find(|entry| entry.name == ACTIVE_FILE_NAME)
                                    {
                                        entry.written = Some(sha256(&bytes));
                                    }
                                }
                                Err(error) => failure = Some(io_error(&path, error)),
                            }
                        }
                    }
                    Ok(()) => {}
                    Err(error) => failure = Some(error),
                }
            }
        }
        if failure.is_none() {
            if let Some((path, _)) = self
                .backup
                .as_ref()
                .and_then(|backup| backup.managed_record.as_ref())
            {
                if let Err(error) = adpi_win::installer::update_install_record_version(
                    path,
                    &plan.target.to_string(),
                ) {
                    failure = Some(UpdateError::Host(format!(
                        "cannot update {}: {error}",
                        path.display()
                    )));
                }
            }
        }
        if failure.is_none() {
            let state = InstallState {
                version: plan.target,
                channel: ReleaseChannel::Stable,
            };
            let encoded = serde_json::to_vec_pretty(&state)
                .map_err(|error| UpdateError::Parse(error.to_string()))?;
            if let Err(error) = write_atomic(&state_path, &encoded) {
                failure = Some(error);
            }
        }
        if let Some(cause) = failure {
            return match self.restore() {
                Ok(()) => Err(cause),
                Err(error) => Err(UpdateError::RestoreFailed {
                    cause: cause.to_string(),
                    error: error.to_string(),
                }),
            };
        }

        self.release_self_image();
        self.prune_backups(MAX_BACKUP_VERSIONS);
        Ok(())
    }

    /// Restores the previous version from the last backup.
    ///
    /// Without a backup this is a no-op, which keeps the state machine working
    /// when the failure happened before anything was replaced. A failed restore
    /// keeps the backup in place: it is the only copy of the previous version
    /// and the next attempt must be able to retry it.
    pub fn restore(&mut self) -> Result<(), UpdateError> {
        let Some(backup) = self.backup.take() else {
            return Ok(());
        };
        let result = self.restore_backup(&backup);
        // Retain ownership until the restored service has passed verification.
        // A second restore can then retry even after a successful file copy.
        self.backup = Some(backup);
        result
    }

    /// Drops the rollback backup after a committed update.
    ///
    /// A successful commit removes the automatic rollback backup: manual
    /// recovery afterwards needs an operator-made LKG copy taken before the
    /// update, because the install root no longer holds the previous version.
    /// A leftover backup is safe, so a removal failure is returned but never
    /// turns an installed update into a failed one. It no longer blocks an
    /// update (only a rollback marker does), though prune may keep the two
    /// newest orphan directories.
    pub fn commit(&mut self) -> Result<(), UpdateError> {
        let Some(backup) = self.backup.take() else {
            return Ok(());
        };
        let marker = backup.directory.join(ROLLBACK_PENDING_MARKER);
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                self.backup = Some(backup);
                return Err(io_error(&marker, error));
            }
        }
        match fs::remove_dir_all(&backup.directory) {
            Ok(()) => {
                if let Some((_, old)) = &backup.self_image_old {
                    let _ = fs::remove_file(old);
                }
                let _ = fs::remove_dir(self.root.join(UPDATE_BACKUP_DIR));
                Ok(())
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => {
                let path = backup.directory.clone();
                self.backup = Some(backup);
                Err(io_error(&path, source))
            }
        }
    }

    fn restore_backup(&mut self, backup: &InstallBackup) -> Result<(), UpdateError> {
        for name in &backup.existed {
            if self.take_fault(&InstallFault::RestoreAsset(name.clone())) {
                return Err(UpdateError::Io {
                    path: self.root.join(name),
                    message: "injected restore failure".to_owned(),
                });
            }
            let source = backup.directory.join(name);
            let target = self.root.join(name);
            let bytes = fs::read(&source).map_err(|error| io_error(&source, error))?;
            write_atomic(&target, &bytes)?;
        }
        for name in &backup.installed {
            if backup.existed.contains(name) {
                continue;
            }
            let target = self.root.join(name);
            if target.is_file() {
                fs::remove_file(&target).map_err(|error| io_error(&target, error))?;
            }
        }
        if let Some((_, old)) = &backup.self_image_old {
            let _ = fs::remove_file(old);
        }
        let state_path = self.root.join(INSTALL_STATE_FILE);
        match &backup.previous_state {
            Some(bytes) => write_atomic(&state_path, bytes)?,
            None => {
                if state_path.is_file() {
                    fs::remove_file(&state_path).map_err(|error| io_error(&state_path, error))?;
                }
            }
        }
        if let Some(data_backup) = &backup.data_backup {
            restore_data_root(data_backup)?;
        }
        if let Some((path, bytes)) = &backup.managed_record {
            write_atomic(path, bytes)?;
        }
        Ok(())
    }

    /// Consumes one injected fault, if any.
    ///
    /// The list is empty in production, so this always returns false there.
    fn take_fault(&mut self, fault: &InstallFault) -> bool {
        match self.faults.iter().position(|candidate| candidate == fault) {
            Some(index) => {
                self.faults.remove(index);
                true
            }
            None => false,
        }
    }

    /// Removes the renamed image of the previous process once the new one is
    /// in place.
    ///
    /// Windows refuses to delete the image of a running process, so this is
    /// best-effort and the next install or commit retries.
    fn release_self_image(&self) {
        let Some(backup) = self.backup.as_ref() else {
            return;
        };
        if let Some((_, old)) = &backup.self_image_old {
            let _ = fs::remove_file(old);
        }
    }

    /// Removes old image leftovers of earlier self-updates.
    fn prune_old_images(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        let mut stale = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_stale_image_name(&name) {
                stale.push(entry.path());
            }
        }
        for path in stale {
            let _ = fs::remove_file(path);
        }
    }

    /// Keeps only the newest `keep` orphan backup directories.
    ///
    /// The backup of the update being committed is never a pruning candidate:
    /// it is the rollback evidence of this run, so orphan pruning must not be
    /// able to delete it even when its version sorts below newer leftovers.
    fn prune_backups(&self, keep: usize) {
        let root = self.root.join(UPDATE_BACKUP_DIR);
        let Ok(entries) = fs::read_dir(&root) else {
            return;
        };
        let active = self.backup.as_ref().map(|backup| backup.directory.clone());
        let mut versions = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || active.as_deref() == Some(path.as_path()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(version) = ReleaseVersion::parse(&name) {
                versions.push((version, path));
            }
        }
        versions.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        for (_, path) in versions.into_iter().skip(keep) {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn parse_install_state(path: &Path, bytes: &[u8]) -> Result<InstallState, UpdateError> {
    serde_json::from_slice(bytes).map_err(|error| {
        UpdateError::Parse(format!(
            "{} is not a valid install state: {error}",
            path.display()
        ))
    })
}

/// Returns true when the target file is the image of the running process.
fn is_running_image(target: &Path, running: Option<&Path>) -> bool {
    let Some(running) = running else {
        return false;
    };
    match (fs::canonicalize(target), fs::canonicalize(running)) {
        (Ok(target), Ok(running)) => target == running,
        _ => false,
    }
}

// A refused rename has not modified the installed files.
fn discard_unmodified_backup(directory: &Path, preexisted: bool) -> Result<(), UpdateError> {
    let marker = directory.join(ROLLBACK_PENDING_MARKER);
    fs::remove_file(&marker).map_err(|error| io_error(&marker, error))?;
    if !preexisted {
        fs::remove_dir_all(directory).map_err(|error| io_error(directory, error))?;
        if let Some(parent) = directory.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(())
}

/// Returns true for the leftover name of a renamed running image.
///
/// Only our own pattern is matched, so an unrelated dotfile of the install root
/// is never deleted by the cleanup.
fn is_stale_image_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".old") else {
        return false;
    };
    // <asset>.<pid>.<sequence>
    let mut parts = rest.rsplitn(3, '.');
    let (Some(sequence), Some(pid), Some(asset)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    is_decimal(pid) && is_decimal(sequence) && classify_asset(asset).is_ok()
}

/// Unique path a running image is renamed to before it is replaced.
fn old_image_path(root: &Path, name: &str) -> PathBuf {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    root.join(format!(".{name}.{}.{sequence}.old", std::process::id()))
}

/// Returns true for the per-attempt staging directory name.
///
/// stage() creates `<version>-<pid>-<sequence>-<nanosecond stamp>`. The check
/// is structural, so an operator directory, another tool's output or an
/// interrupted download with a different shape is never pruned.
fn is_staging_attempt_name(name: &str) -> bool {
    let mut parts = name.rsplitn(4, '-');
    let (Some(stamp), Some(sequence), Some(pid), Some(version)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    ReleaseVersion::parse(version).is_ok()
        && is_decimal(pid)
        && is_decimal(sequence)
        && is_decimal(stamp)
}

fn is_decimal(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Open handle of one staging attempt that keeps it from being pruned.
///
/// The pid in the attempt name is only a hint: it can be reused and it says
/// nothing about a second updater of the same process. The held lock is the
/// authority while the process is alive.
#[derive(Debug)]
struct StagingAttemptLock {
    path: PathBuf,
    _file: fs::File,
}

impl StagingAttemptLock {
    /// Creates and opens the lock file of a staging attempt.
    fn acquire(directory: &Path) -> Result<Self, UpdateError> {
        let path = directory.join(STAGING_ATTEMPT_LOCK);
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Deny sharing: a pruner cannot open this file while the
            // attempt is in use, even from another process.
            options.share_mode(0);
        }
        let file = options
            .open(&path)
            .map_err(|source| io_error(&path, source))?;
        Ok(Self { path, _file: file })
    }

    /// Returns true when another handle still holds this attempt's lock.
    fn is_held(directory: &Path) -> bool {
        let path = directory.join(STAGING_ATTEMPT_LOCK);
        match fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => {
                drop(file);
                false
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => false,
            // A sharing violation or any other refusal means the attempt
            // may be in use; keep it instead of guessing.
            Err(_) => true,
        }
    }
}

impl PartialEq for StagingAttemptLock {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for StagingAttemptLock {}

/// Keeps at most `keep` staging attempts next to the install root.
///
/// Entries that do not match is_staging_attempt_name are always preserved.
/// A held attempt lock is never pruned. Without a lock file the attempt is
/// kept until the TTL, because another updater may be between creating the
/// directory and locking it; a released lock proves the attempt is done.
fn prune_staging_directories(root: &Path, keep: usize) {
    prune_staging_attempts(root, keep, STAGING_ATTEMPT_TTL, SystemTime::now());
}

fn prune_staging_attempts(root: &Path, keep: usize, ttl: Duration, now: SystemTime) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut attempts = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_staging_attempt_name(&name) {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .unwrap_or(UNIX_EPOCH);
        attempts.push((modified, path));
    }
    attempts.sort_by_key(|attempt| std::cmp::Reverse(attempt.0));
    for (modified, path) in attempts.into_iter().skip(keep) {
        if StagingAttemptLock::is_held(&path) {
            continue;
        }
        let age = now.duration_since(modified).unwrap_or_default();
        if !path.join(STAGING_ATTEMPT_LOCK).exists() && age < ttl {
            continue;
        }
        let _ = fs::remove_dir_all(path);
    }
}
/// Reads the install record that a rollback must restore.
///
/// A missing file means "nothing installed"; any other read failure or a
/// corrupt document fails the install instead of silently dropping the record.
fn read_previous_install_state(path: &Path) -> Result<Option<Vec<u8>>, UpdateError> {
    match fs::read(path) {
        Ok(bytes) => {
            parse_install_state(path, &bytes)?;
            Ok(Some(bytes))
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_error(path, source)),
    }
}

/// Reads staged.json as untrusted resume metadata.
///
/// A missing or malformed file is ignored: it can never supply a digest, so it
/// carries no trust. Only a parseable version mismatch blocks the install.
fn read_staged_manifest(directory: &Path) -> Result<Option<StagedManifest>, UpdateError> {
    let path = directory.join(STAGED_MANIFEST_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error(&path, source)),
    };
    Ok(serde_json::from_slice(&bytes).ok())
}

fn read_staged_regular_file(
    path: &Path,
    label: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, UpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|source| io_error(path, source))?;
    if meta.file_type().is_symlink() || is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(UpdateError::Host(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(UpdateError::ResponseTooLarge {
            url: path.display().to_string(),
            limit: max_bytes,
        });
    }
    use std::io::Read as _;
    let file = fs::File::open(path).map_err(|source| io_error(path, source))?;
    let mut body = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|source| io_error(path, source))?;
    if body.len() > max_bytes {
        return Err(UpdateError::ResponseTooLarge {
            url: path.display().to_string(),
            limit: max_bytes,
        });
    }
    Ok(body)
}

/// Re-verifies a staged handoff directory from scratch without trusting `staged.json`.
///
/// Validates that `attempt_dir` is a plain local directory, parses and
/// cryptographically verifies `release.json` against `trust`, recomputes the
/// SHA-256 of every declared asset from disk, and validates config assets with
/// the current process's parser.
pub fn verify_staged_attempt(
    attempt_dir: &Path,
    trust: &dyn AttestationTrust,
) -> Result<(ReleaseMetadata, BTreeMap<String, Sha256Digest>), UpdateError> {
    validate_plain_local_dir(
        attempt_dir,
        "staged attempt directory",
        DirPresence::MustExist,
    )?;
    let manifest_bytes = read_staged_regular_file(
        &attempt_dir.join(RELEASE_MANIFEST_FILE),
        "staged release manifest",
        MAX_MANIFEST_BYTES,
    )?;
    let metadata = ReleaseMetadata::from_json(&manifest_bytes)?;
    metadata.validate()?;
    metadata.verify_attestation(trust)?;

    let mut verified = BTreeMap::new();
    let mut downloads = Vec::with_capacity(metadata.assets.len());
    for asset in &metadata.assets {
        let kind = classify_asset(&asset.name)?;
        let body =
            read_staged_regular_file(&attempt_dir.join(&asset.name), &asset.name, MAX_ASSET_BYTES)?;
        let actual = u64::try_from(body.len()).unwrap_or(u64::MAX);
        if asset.size != actual {
            return Err(UpdateError::AssetSizeMismatch {
                name: asset.name.clone(),
                declared: asset.size,
                actual,
            });
        }
        let digest = sha256(&body);
        let expected = metadata
            .checksums
            .get(&asset.name)
            .ok_or_else(|| UpdateError::MissingChecksum(asset.name.clone()))?;
        if *expected != digest {
            return Err(UpdateError::ChecksumMismatch {
                name: asset.name.clone(),
                expected: *expected,
                actual: digest,
            });
        }
        verified.insert(asset.name.clone(), digest);
        downloads.push(Download {
            name: asset.name.clone(),
            kind,
            body,
            digest,
        });
    }

    validate_config_assets(&downloads)?;
    Ok((metadata, verified))
}

fn reject_unrecorded_files(directory: &Path, plan: &UpdatePlan) -> Result<(), UpdateError> {
    let entries = fs::read_dir(directory).map_err(|source| io_error(directory, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| io_error(directory, source))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == STAGED_MANIFEST_FILE
            || name == RELEASE_MANIFEST_FILE
            || name == STAGING_ATTEMPT_LOCK
        {
            continue;
        }
        if !plan.verified.contains_key(&name) {
            return Err(UpdateError::UnrecordedAsset(name));
        }
    }
    Ok(())
}

/// Self-test executed after the updated service starts.
pub trait SelfTestProbe {
    /// Returns an error when the installed version is not healthy.
    fn self_test(&self, version: &ReleaseVersion) -> Result<(), UpdateError>;

    /// Confirms the version of a running installation before file changes.
    fn confirm_running_version(&self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        self.self_test(version)
    }
}

/// Real adapter that drives the service lifecycle and the install root.
pub struct ServiceUpdateHost<Control: ServiceControl, Probe: SelfTestProbe> {
    service: ServiceHost<Control>,
    installer: InstallRoot,
    probe: Probe,
    original_state: Option<ServiceState>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleIntent {
    schema: u32,
    current: ReleaseVersion,
    target: ReleaseVersion,
    original_service_state: String,
    recovery_attempts: u8,
    phase: LifecyclePhase,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LifecyclePhase {
    Preparing,
    FilesMayChange,
}

const MAX_PREPARATION_RECOVERY_ATTEMPTS: u8 = 3;

impl<Control: ServiceControl, Probe: SelfTestProbe> ServiceUpdateHost<Control, Probe> {
    /// Creates the adapter around a service control, an install root and a probe.
    pub fn new(control: Control, installer: InstallRoot, probe: Probe) -> Self {
        Self {
            service: ServiceHost::new(control),
            installer,
            probe,
            original_state: None,
        }
    }

    /// Returns the service control for diagnostics and tests.
    #[must_use]
    pub fn control(&self) -> &Control {
        self.service.control()
    }

    /// Returns the install root.
    #[must_use]
    pub fn installer(&self) -> &InstallRoot {
        &self.installer
    }

    /// Recovers an interrupted update only before any backup or file replacement.
    /// A transaction with a backup requires manual recovery until its contents can
    /// be independently authenticated. The intent remains on any failure.
    pub fn recover_interrupted_update(&mut self) -> Result<(), UpdateError> {
        self.installer.acquire_update_lock()?;
        let path = self
            .installer
            .root
            .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        let metadata = fs::symlink_metadata(&path).map_err(|error| io_error(&path, error))?;
        if !metadata.is_file() || is_reparse_metadata(&metadata) || metadata.len() > 4096 {
            return Err(UpdateError::Host(
                "invalid update lifecycle file".to_owned(),
            ));
        }
        let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
        let mut intent: LifecycleIntent = serde_json::from_slice(&bytes)
            .map_err(|error| UpdateError::Parse(format!("invalid update lifecycle: {error}")))?;
        if intent.schema != 2
            || intent.phase != LifecyclePhase::Preparing
            || intent.current >= intent.target
            || !matches!(
                intent.original_service_state.as_str(),
                "running" | "stopped"
            )
            || intent.recovery_attempts >= MAX_PREPARATION_RECOVERY_ATTEMPTS
        {
            return Err(UpdateError::Host(
                "unsupported or exhausted update recovery intent".to_owned(),
            ));
        }
        let backup_root = self.installer.root.join(UPDATE_BACKUP_DIR);
        validate_plain_local_dir(&backup_root, "backup root", DirPresence::MayBeCreated)?;
        let backup = backup_root.join(intent.target.to_string());
        match fs::symlink_metadata(&backup) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(UpdateError::Host(format!(
                    "backup exists at {}; file recovery requires manual inspection",
                    backup.display()
                )))
            }
            Err(error) => return Err(io_error(&backup, error)),
        }
        self.installer.lifecycle_intent = Some(bytes);
        self.installer.ensure_no_pending_rollback()?;
        if self
            .installer
            .recorded_version(self.installer.data_root.is_some())?
            != Some(intent.current)
        {
            return Err(UpdateError::Host(
                "installed version does not match recovery intent".to_owned(),
            ));
        }
        let state = self.service.refresh_state().map_err(host_error)?;
        if !matches!(state, ServiceState::Running | ServiceState::Stopped) {
            return Err(UpdateError::Host(format!(
                "cannot recover service in state {state:?}"
            )));
        }
        intent.recovery_attempts += 1;
        let updated =
            serde_json::to_vec(&intent).map_err(|error| UpdateError::Parse(error.to_string()))?;
        write_atomic(&path, &updated)?;
        self.installer.lifecycle_intent = Some(updated);
        if state == ServiceState::Stopped {
            self.service.start().map_err(host_error)?;
        }
        let test_result = self.probe.self_test(&intent.current);
        if intent.original_service_state == "stopped" {
            self.service.refresh_state().map_err(host_error)?;
            self.service.stop().map_err(host_error)?;
        }
        test_result?;
        let expected = if intent.original_service_state == "running" {
            ServiceState::Running
        } else {
            ServiceState::Stopped
        };
        if self.service.refresh_state().map_err(host_error)? != expected {
            return Err(UpdateError::Host(
                "original service state was not restored".to_owned(),
            ));
        }
        self.finish_update()
    }
}

fn host_error(error: ServiceError) -> UpdateError {
    UpdateError::Host(error.to_string())
}

impl<Control: ServiceControl, Probe: SelfTestProbe> UpdateHost
    for ServiceUpdateHost<Control, Probe>
{
    fn prepare(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.installer.acquire_update_lock()?;
        self.installer.ensure_no_pending_rollback()?;
        if let Some(recorded) = self.installer.effective_installed_version()? {
            if recorded != plan.current {
                return Err(UpdateError::StaleInstallState {
                    planned: plan.current,
                    recorded,
                });
            }
            if plan.is_current() {
                self.probe.self_test(&recorded).map_err(|error| {
                    UpdateError::Host(format!(
                        "cannot confirm recorded version {recorded} on the running service: {error}"
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn begin_update(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        if !self.installer.holds_update_lock() || self.installer.lifecycle_intent.is_some() {
            return Err(UpdateError::Host(
                "update lifecycle requires a fresh locked installation".to_owned(),
            ));
        }
        self.installer.ensure_no_pending_rollback()?;
        let state = self.service.refresh_state().map_err(host_error)?;
        let state_name = match state {
            ServiceState::Running => {
                self.probe.confirm_running_version(&plan.current).map_err(|error| {
                    UpdateError::Host(format!(
                        "RecoveryRequired: the recorded version {} could not be confirmed: {error}", plan.current
                    ))
                })?;
                "running"
            }
            ServiceState::Stopped => "stopped",
            ServiceState::Paused => {
                return Err(UpdateError::Host(
                    "resume or stop the paused service before updating".to_owned(),
                ))
            }
            ServiceState::Stopping => {
                return Err(UpdateError::Host(
                    "service is stopping; cannot begin update".to_owned(),
                ))
            }
        };
        let path = self
            .installer
            .root
            .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        let intent = serde_json::to_vec(&LifecycleIntent {
            schema: 2,
            current: plan.current,
            target: plan.target,
            original_service_state: state_name.to_owned(),
            recovery_attempts: 0,
            phase: LifecyclePhase::Preparing,
        })
        .map_err(|error| UpdateError::Parse(error.to_string()))?;
        write_atomic(&path, &intent)?;
        self.installer.lifecycle_intent = Some(intent);
        self.original_state = Some(state);
        Ok(())
    }

    fn finish_update(&mut self) -> Result<(), UpdateError> {
        let path = self
            .installer
            .root
            .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        let expected = self
            .installer
            .lifecycle_intent
            .as_ref()
            .ok_or_else(|| UpdateError::Host("no owned update lifecycle intent".to_owned()))?;
        let actual = fs::read(&path).map_err(|error| io_error(&path, error))?;
        if actual != *expected {
            return Err(UpdateError::Host(format!(
                "update lifecycle intent changed at {}",
                path.display()
            )));
        }
        fs::remove_file(&path).map_err(|error| io_error(&path, error))?;
        self.installer.lifecycle_intent = None;
        self.original_state = None;
        Ok(())
    }

    fn cancel_if_unchanged(&mut self) -> Result<(), UpdateError> {
        let state = self.service.refresh_state().map_err(host_error)?;
        if Some(state) != self.original_state {
            return Err(UpdateError::Host(format!(
                "original service state not confirmed: {state:?}"
            )));
        }
        self.finish_update()
    }

    fn finish_rollback(&mut self) -> Result<(), UpdateError> {
        self.leave_maintenance()?;
        let state = self.service.refresh_state().map_err(host_error)?;
        let original = self
            .original_state
            .ok_or_else(|| UpdateError::Host("original service state is unknown".to_owned()))?;
        if state != original {
            match (state, original) {
                (ServiceState::Running, ServiceState::Stopped) => {
                    self.service.stop().map_err(host_error)?
                }
                (ServiceState::Running, ServiceState::Paused) => {
                    self.service.pause().map_err(host_error)?
                }
                (ServiceState::Paused, ServiceState::Running) => {
                    self.service.resume().map_err(host_error)?
                }
                _ => {
                    return Err(UpdateError::Host(format!(
                        "cannot restore service state {original:?} from {state:?}"
                    )))
                }
            }
        }
        let state = self.service.refresh_state().map_err(host_error)?;
        if state != original {
            return Err(UpdateError::Host(format!(
                "original service state not restored: {state:?}"
            )));
        }
        Ok(())
    }

    fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
        // Serialize updaters before the service is stopped or files change.
        self.installer.acquire_update_lock()?;
        // The local ServiceHost starts as Stopped, which says nothing about the
        // real SCM. Query it and fail closed when it cannot be read: treating a
        // running service as local Stopped would replace files under a live
        // service.
        let state = self.service.refresh_state().map_err(host_error)?;
        match state {
            ServiceState::Stopped | ServiceState::Paused => Ok(()),
            ServiceState::Running => self.service.pause().map_err(host_error),
            ServiceState::Stopping => Err(UpdateError::Host(
                "service is stopping and cannot enter maintenance".to_owned(),
            )),
        }
    }

    fn stop_service(&mut self) -> Result<(), UpdateError> {
        // A service started after a stopped-state observation has not been
        // verified. Keep the intent if the first stop cannot proceed safely.
        let state = self.service.refresh_state().map_err(host_error)?;
        if state != ServiceState::Stopped && self.original_state == Some(ServiceState::Stopped) {
            if let Some(bytes) = self.installer.lifecycle_intent.as_ref() {
                let intent: LifecycleIntent = serde_json::from_slice(bytes)
                    .map_err(|error| UpdateError::Parse(error.to_string()))?;
                if intent.phase == LifecyclePhase::Preparing {
                    return Err(UpdateError::Host(
                        "the service started after preparation; retry after verifying its version"
                            .to_owned(),
                    ));
                }
            }
        }
        self.service.stop().map_err(host_error)?;
        let state = self.service.refresh_state().map_err(host_error)?;
        if state == ServiceState::Stopped {
            Ok(())
        } else {
            Err(UpdateError::Host(format!(
                "SCM still reports the service as {state:?} after stop; refusing to replace files"
            )))
        }
    }

    fn install_release(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        // The last barrier before files change: only a confirmed SCM stop
        // allows the install to touch the install root.
        let state = self.service.refresh_state().map_err(host_error)?;
        if state != ServiceState::Stopped {
            return Err(UpdateError::Host(format!(
                "service state is {state:?}; files are replaced only after a confirmed SCM stop"
            )));
        }
        self.installer.ensure_no_pending_rollback()?;
        let bytes = self.installer.lifecycle_intent.as_ref().ok_or_else(|| {
            UpdateError::Host("no owned update lifecycle intent before file changes".to_owned())
        })?;
        let mut intent: LifecycleIntent =
            serde_json::from_slice(bytes).map_err(|error| UpdateError::Parse(error.to_string()))?;
        intent.phase = LifecyclePhase::FilesMayChange;
        let updated =
            serde_json::to_vec(&intent).map_err(|error| UpdateError::Parse(error.to_string()))?;
        let path = self
            .installer
            .root
            .join(adpi_win::update_lock::UPDATE_LIFECYCLE_FILE);
        write_atomic(&path, &updated)?;
        self.installer.lifecycle_intent = Some(updated);
        self.installer.install(plan)
    }

    fn start_service(&mut self) -> Result<(), UpdateError> {
        self.service.start().map_err(host_error)
    }

    fn self_test(&mut self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        self.probe.self_test(version)
    }

    fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        if !self.installer.has_backup() {
            // A backup may have been interrupted before the in-memory restore
            // plan was established. Never clear that transaction's marker.
            self.installer.ensure_no_pending_rollback()?;
        }
        self.installer.restore()
    }

    fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
        if self.service.state() == ServiceState::Paused {
            return self.service.resume().map_err(host_error);
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<(), UpdateError> {
        self.installer.commit()
    }

    fn record_installed_version(&mut self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        if !should_sync_uninstall_version(&self.installer.root) {
            return Ok(());
        }
        sync_uninstall_display_version(version)
    }

    fn mark_rollback_pending(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        let marker = self
            .installer
            .root
            .join(UPDATE_BACKUP_DIR)
            .join(plan.target.to_string())
            .join(ROLLBACK_PENDING_MARKER);
        write_atomic(&marker, b"rollback pending\n")
    }

    fn clear_rollback_pending(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        if self.installer.has_backup() {
            return self.installer.commit();
        }
        let marker = self
            .installer
            .root
            .join(UPDATE_BACKUP_DIR)
            .join(plan.target.to_string())
            .join(ROLLBACK_PENDING_MARKER);
        match fs::remove_file(&marker) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_error(&marker, error)),
        }
    }
}

/// Failure of release verification, staging or the update state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// Transport could not complete a request.
    Transport(String),
    /// Server answered with a status other than 200.
    HttpStatus {
        /// Requested URL.
        url: String,
        /// Received status code.
        status: u16,
    },
    /// Response body exceeded the accepted limit.
    ResponseTooLarge {
        /// Requested URL.
        url: String,
        /// Accepted limit in bytes.
        limit: usize,
    },
    /// JSON, TOML or semantic parsing failed.
    Parse(String),
    /// Channel is not the stable channel.
    UnsupportedChannel(String),
    /// GitHub release is not a stable release.
    NotStable {
        /// Why the release was refused.
        reason: String,
    },
    /// Asset is not an AdaptiveDPI artifact.
    ForbiddenAsset {
        /// Offending asset name.
        name: String,
        /// Why it is refused.
        reason: String,
    },
    /// Expected asset is missing.
    MissingAsset(String),
    /// Staged directory contains a file that the verified plan did not record.
    UnrecordedAsset(String),
    /// Another updater owns the install-root lock.
    UpdateBusy {
        /// Lock file that is already held.
        path: PathBuf,
    },
    /// Plan carries no verified digests, so its payload cannot be trusted.
    VerifiedDigestsMissing,
    /// Asset has no checksum in the manifest.
    MissingChecksum(String),
    /// Manifest has a checksum for an asset that is not listed.
    UnknownChecksum(String),
    /// Downloaded bytes do not match the release checksum.
    ChecksumMismatch {
        /// Asset name.
        name: String,
        /// Digest from the manifest.
        expected: Sha256Digest,
        /// Digest of the downloaded bytes.
        actual: Sha256Digest,
    },
    /// Release asset declares a zero size and cannot be verified byte-for-byte.
    EmptyAsset(String),
    /// Downloaded size does not match the declared size.
    AssetSizeMismatch {
        /// Asset name.
        name: String,
        /// Declared size in bytes.
        declared: u64,
        /// Received size in bytes.
        actual: u64,
    },
    /// Attestation does not bind the release artifacts.
    AttestationMismatch {
        /// Why the attestation was refused.
        reason: String,
    },
    /// Signature verification failed or is unavailable.
    AttestationSignatureRejected {
        /// Why the signature was refused.
        reason: String,
    },
    /// Manifest version and git tag disagree.
    VersionMismatch {
        /// Version inside the manifest.
        manifest: ReleaseVersion,
        /// Version parsed from the git tag.
        tag: ReleaseVersion,
    },
    /// Asset URL is not a GitHub release URL.
    AssetUrlRejected {
        /// Asset name.
        name: String,
        /// Rejected URL with the reason.
        url: String,
    },
    /// Strategies or configuration document failed schema validation.
    InvalidConfig(String),
    /// Staged manifest version does not match the plan target.
    StagedVersionMismatch {
        /// Version recorded in the staging manifest.
        staged: ReleaseVersion,
        /// Version requested by the plan.
        target: ReleaseVersion,
    },
    /// Downgrades are not supported.
    Downgrade {
        /// Installed version.
        current: ReleaseVersion,
        /// Requested target.
        target: ReleaseVersion,
    },
    /// The install record changed after the plan was built.
    StaleInstallState {
        /// Version the plan was built from.
        planned: ReleaseVersion,
        /// Version recorded in the install root under the lock.
        recorded: ReleaseVersion,
    },
    /// A rollback backup still carries a pending marker.
    PendingRollback {
        /// Version of the backup directory (the unfinished attempt's target).
        version: ReleaseVersion,
        /// Backup directory left by the unfinished attempt.
        backup: PathBuf,
    },
    /// Neither the install root nor the installer record names a version.
    InstalledVersionUnknown,
    /// Replacing the running executable was refused by the operating system.
    ///
    /// Nothing was replaced: the caller must restart and retry the update.
    SelfUpdateRequiresRestart {
        /// Running image that could not be moved aside.
        path: PathBuf,
        /// Operating-system message.
        message: String,
    },
    /// Installing failed and the automatic internal restore failed as well.
    ///
    /// The rollback backup is preserved so the outer state machine can retry
    /// the restore and report RollbackFailed instead of a successful rollback.
    RestoreFailed {
        /// Failure that triggered the restore.
        cause: String,
        /// Failure of the restore itself.
        error: String,
    },
    /// The update was installed but the service could not leave maintenance.
    ///
    /// The report is preserved so the caller can surface the committed state
    /// instead of losing it behind a bare lifecycle error.
    MaintenanceNotRestored {
        /// Report of the committed update.
        report: Box<UpdateReport>,
        /// Lifecycle failure.
        error: String,
    },
    /// Filesystem operation failed.
    Io {
        /// Affected path.
        path: PathBuf,
        /// Operating-system message.
        message: String,
    },
    /// The update host could not complete a lifecycle step.
    Host(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(reason) => write!(f, "release transport failed: {reason}"),
            Self::HttpStatus { url, status } => {
                write!(f, "release request to {url} returned HTTP {status}")
            }
            Self::ResponseTooLarge { url, limit } => {
                write!(f, "response from {url} exceeds {limit} bytes")
            }
            Self::Parse(reason) => write!(f, "cannot parse release data: {reason}"),
            Self::UnsupportedChannel(channel) => {
                write!(f, "release channel {channel} is not supported")
            }
            Self::NotStable { reason } => write!(f, "release is not stable: {reason}"),
            Self::ForbiddenAsset { name, reason } => {
                write!(f, "release asset {name} is not allowed: {reason}")
            }
            Self::MissingAsset(name) => write!(f, "release asset {name} is missing"),
            Self::UnrecordedAsset(name) => write!(
                f,
                "staged file {name} is not recorded in the verified update plan"
            ),
            Self::UpdateBusy { path } => write!(
                f,
                "another updater holds {}; stop it or remove the stale lock after confirming that no updater runs",
                path.display()
            ),
            Self::VerifiedDigestsMissing => f.write_str(
                "update plan has no verified digests; refusing to install unverified payload",
            ),
            Self::MissingChecksum(name) => write!(f, "release asset {name} has no checksum"),
            Self::UnknownChecksum(name) => {
                write!(f, "release checksum for {name} has no matching asset")
            }
            Self::ChecksumMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "checksum mismatch for {name}: expected {expected}, got {actual}"
            ),
            Self::EmptyAsset(name) => write!(
                f,
                "release asset {name} declares zero bytes; refusing to install an unmeasured artifact"
            ),
            Self::AssetSizeMismatch {
                name,
                declared,
                actual,
            } => write!(
                f,
                "size mismatch for {name}: declared {declared} bytes, got {actual}"
            ),
            Self::AttestationMismatch { reason } => {
                write!(
                    f,
                    "release attestation is not bound to the assets: {reason}"
                )
            }
            Self::AttestationSignatureRejected { reason } => {
                write!(f, "release signature was rejected: {reason}")
            }
            Self::VersionMismatch { manifest, tag } => write!(
                f,
                "release manifest version {manifest} does not match tag version {tag}"
            ),
            Self::AssetUrlRejected { name, url } => {
                write!(f, "release asset {name} has an untrusted URL: {url}")
            }
            Self::InvalidConfig(reason) => write!(f, "release configuration is invalid: {reason}"),
            Self::StagedVersionMismatch { staged, target } => write!(
                f,
                "staged version {staged} does not match the planned target {target}"
            ),
            Self::Downgrade { current, target } => {
                write!(f, "cannot downgrade from {current} to {target}")
            }
            Self::StaleInstallState { planned, recorded } => write!(
                f,
                "install record already says {recorded} but the plan was built from {planned}; re-check the release"
            ),
            Self::PendingRollback { version, backup } => write!(
                f,
                "the rollback backup for {version} at {} is still pending; preserve it and check docs/rollback.md before retrying. scripts/rollback-restore.ps1 applies only to legacy flat backups without recovery.json",
                backup.display()
            ),
            Self::InstalledVersionUnknown => f.write_str(
                "cannot determine the installed version: the install root has no install.json and no installer record was found; refusing to assume 0.0.0",
            ),
            Self::SelfUpdateRequiresRestart { path, message } => write!(
                f,
                "cannot move the running image {} aside ({message}); restart and retry, no file was replaced",
                path.display()
            ),
            Self::RestoreFailed { cause, error } => write!(
                f,
                "install failed ({cause}) and restoring the previous version failed: {error}"
            ),
            Self::MaintenanceNotRestored { report, error } => write!(
                f,
                "installed {} but the service could not leave maintenance: {error}",
                report.installed_version
            ),
            Self::Io { path, message } => {
                write!(f, "update I/O failed for {}: {message}", path.display())
            }
            Self::Host(reason) => write!(f, "update host failed: {reason}"),
        }
    }
}

impl std::error::Error for UpdateError {}

fn io_error(path: &Path, source: io::Error) -> UpdateError {
    UpdateError::Io {
        path: path.to_path_buf(),
        message: source.to_string(),
    }
}

fn is_reparse_metadata(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("asset");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp = directory.join(format!(
        ".{name}.{}.{stamp}.{sequence}.tmp",
        std::process::id()
    ));

    let outcome = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp);
    }
    outcome.map_err(|source| io_error(path, source))
}

struct PreparedDataRootUpdate {
    data_root: PathBuf,
    _lock: DirectoryLock,
    writes: Vec<(String, Vec<u8>)>,
    sync_active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirPresence {
    MustExist,
    MayBeCreated,
}

fn is_reparse_point_meta(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn streaming_sha256_file(path: &Path) -> Result<Sha256Digest, io::Error> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(Sha256Digest(hasher.finalize().into()))
}

fn ensure_plain_dir_metadata(
    target: &Path,
    label: &str,
    meta: &fs::Metadata,
) -> Result<(), UpdateError> {
    if meta.file_type().is_symlink() {
        return Err(UpdateError::Host(format!(
            "{label} {} must not be a symlink or reparse point",
            target.display()
        )));
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(UpdateError::Host(format!(
                "{label} {} must not be a reparse point",
                target.display()
            )));
        }
    }
    if !meta.is_dir() {
        return Err(UpdateError::Host(format!(
            "{label} {} must be a directory",
            target.display()
        )));
    }
    Ok(())
}

fn validate_plain_local_dir(
    path: &Path,
    label: &str,
    presence: DirPresence,
) -> Result<(), UpdateError> {
    if !path.is_absolute() {
        return Err(UpdateError::Host(format!(
            "{label} {} must be an absolute path",
            path.display()
        )));
    }
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(UpdateError::Host(format!(
            "{label} {} must not contain '.' or '..' components",
            path.display()
        )));
    }
    let mut acc = PathBuf::new();
    for component in path.components() {
        acc.push(component);
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        let meta = match fs::symlink_metadata(&acc) {
            Ok(meta) => meta,
            Err(e)
                if presence == DirPresence::MayBeCreated && e.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(e) => {
                return Err(UpdateError::Host(format!(
                    "{label} component {} is not accessible: {e}",
                    acc.display()
                )));
            }
        };
        ensure_plain_dir_metadata(&acc, &format!("{label} component"), &meta)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => ensure_plain_dir_metadata(path, label, &meta),
        Err(e) if presence == DirPresence::MayBeCreated && e.kind() == io::ErrorKind::NotFound => {
            Ok(())
        }
        Err(e) => Err(UpdateError::Host(format!(
            "{label} {} must be an existing directory: {e}",
            path.display()
        ))),
    }
}

fn merge_release_dns_pin_hosts(
    existing_text: &str,
    release_text: &str,
) -> Result<Option<String>, UpdateError> {
    let existing_cfg = toml::from_str::<adpi_config::ServiceConfig>(existing_text)
        .map_err(|error| UpdateError::Parse(format!("existing {SERVICE_FILE}: {error}")))?;
    let release_cfg = toml::from_str::<adpi_config::ServiceConfig>(release_text)
        .map_err(|error| UpdateError::Parse(format!("release {SERVICE_FILE}: {error}")))?;

    if !existing_cfg.dns_pin.enabled || release_cfg.dns_pin.hosts.is_empty() {
        return Ok(None);
    }

    let existing_total = existing_cfg.dns_pin.hosts.len() + existing_cfg.dns_pin.static_hosts.len();
    let mut added: Vec<String> = Vec::new();
    for host in release_cfg.dns_pin.hosts {
        if existing_total + added.len() >= adpi_config::DNS_PIN_MAX_HOSTS {
            break;
        }
        let in_hosts = existing_cfg
            .dns_pin
            .hosts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&host));
        let in_static = existing_cfg
            .dns_pin
            .static_hosts
            .keys()
            .any(|existing| existing.eq_ignore_ascii_case(&host));
        let in_added = added
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&host));
        if !in_hosts && !in_static && !in_added {
            added.push(host);
        }
    }

    if added.is_empty() {
        return Ok(None);
    }

    let mut table: toml::Table = toml::from_str(existing_text)
        .map_err(|error| UpdateError::Parse(format!("existing {SERVICE_FILE}: {error}")))?;
    let merged_hosts = existing_cfg
        .dns_pin
        .hosts
        .into_iter()
        .chain(added)
        .map(toml::Value::String)
        .collect();
    match table.get_mut("dns_pin").and_then(toml::Value::as_table_mut) {
        Some(dns_pin_table) => {
            dns_pin_table.insert("hosts".to_owned(), toml::Value::Array(merged_hosts));
        }
        None => {
            let mut dns_pin_table = toml::Table::new();
            dns_pin_table.insert("hosts".to_owned(), toml::Value::Array(merged_hosts));
            table.insert("dns_pin".to_owned(), toml::Value::Table(dns_pin_table));
        }
    }
    let encoded =
        toml::to_string_pretty(&table).map_err(|error| UpdateError::Parse(error.to_string()))?;
    Ok(Some(encoded))
}

fn load_existing_domain_rules(data_root: &Path) -> Result<Vec<DomainRule>, UpdateError> {
    let active_path = data_root.join(ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let store =
            FileConfigStore::open(data_root, Arc::new(SystemClock::new())).map_err(|error| {
                UpdateError::Host(format!("cannot read {ACTIVE_FILE_NAME}: {error}"))
            })?;
        return Ok(store.current().domains.clone());
    }
    let domains_path = data_root.join(DOMAINS_FILE);
    if domains_path.is_file() {
        let existing =
            fs::read_to_string(&domains_path).map_err(|source| io_error(&domains_path, source))?;
        let parsed: DomainsFile = toml::from_str(&existing)
            .map_err(|error| UpdateError::Parse(format!("existing {DOMAINS_FILE}: {error}")))?;
        return Ok(parsed.rules);
    }
    Ok(Vec::new())
}

fn merge_release_domain_priorities(
    existing_rules: &[DomainRule],
    release_domains_text: &str,
    effective_strategies_text: &str,
) -> Result<Option<String>, UpdateError> {
    if existing_rules.is_empty() {
        return Ok(None);
    }

    let mut release_domains: DomainsFile = toml::from_str(release_domains_text)
        .map_err(|error| UpdateError::Parse(format!("release {DOMAINS_FILE}: {error}")))?;
    let strategies_file: StrategiesFile = toml::from_str(effective_strategies_text)
        .map_err(|error| UpdateError::Parse(format!("effective {STRATEGIES_FILE}: {error}")))?;

    let enabled_strategies: BTreeSet<&str> = strategies_file
        .strategies
        .iter()
        .filter(|strategy| strategy.enabled)
        .map(|strategy| strategy.id.as_str())
        .collect();

    let mut user_first_by_pattern: BTreeMap<&str, &adpi_model::StrategyId> = BTreeMap::new();
    for rule in existing_rules {
        if rule.action != RuleAction::Allow {
            continue;
        }
        if let Some(first) = rule.strategy_candidates.first() {
            user_first_by_pattern
                .entry(rule.pattern.as_str())
                .or_insert(first);
        }
    }

    if user_first_by_pattern.is_empty() {
        return Ok(None);
    }

    let mut changed_indices: Vec<usize> = Vec::new();
    for (index, rule) in release_domains.rules.iter_mut().enumerate() {
        if rule.action != RuleAction::Allow {
            continue;
        }
        let Some(&user_first) = user_first_by_pattern.get(rule.pattern.as_str()) else {
            continue;
        };
        if !enabled_strategies.contains(user_first.as_str()) {
            continue;
        }
        if rule.strategy_candidates.first() == Some(user_first) {
            continue;
        }
        let mut updated = Vec::with_capacity(rule.strategy_candidates.len() + 1);
        updated.push(user_first.clone());
        for candidate in rule.strategy_candidates.drain(..) {
            if &candidate != user_first {
                updated.push(candidate);
            }
        }
        rule.strategy_candidates = updated;
        changed_indices.push(index);
    }

    if changed_indices.is_empty() {
        return Ok(None);
    }

    let mut table: toml::Table = toml::from_str(release_domains_text)
        .map_err(|error| UpdateError::Parse(format!("release {DOMAINS_FILE}: {error}")))?;
    if let Some(rules_array) = table.get_mut("rules").and_then(toml::Value::as_array_mut) {
        if rules_array.len() == release_domains.rules.len() {
            for index in changed_indices {
                if let Some(rule_table) = rules_array[index].as_table_mut() {
                    let values = release_domains.rules[index]
                        .strategy_candidates
                        .iter()
                        .map(|id| toml::Value::String(id.as_str().to_owned()))
                        .collect();
                    rule_table.insert("strategy_candidates".to_owned(), toml::Value::Array(values));
                }
            }
            let encoded = toml::to_string_pretty(&table)
                .map_err(|error| UpdateError::Parse(error.to_string()))?;
            return Ok(Some(encoded));
        }
    }

    let encoded = toml::to_string_pretty(&release_domains)
        .map_err(|error| UpdateError::Parse(error.to_string()))?;
    Ok(Some(encoded))
}

fn prepare_data_root_update(
    data_root: &Path,
    config_assets: &BTreeMap<String, Vec<u8>>,
) -> Result<PreparedDataRootUpdate, UpdateError> {
    validate_plain_local_dir(data_root, "data root", DirPresence::MustExist)?;
    let lock = DirectoryLock::acquire(data_root).map_err(|error| {
        UpdateError::Host(format!(
            "cannot lock data root {}: {error}",
            data_root.display()
        ))
    })?;

    let mut writes: Vec<(String, Vec<u8>)> = Vec::new();
    let service_path = data_root.join(SERVICE_FILE);
    let mut effective_service = if service_path.is_file() {
        let existing =
            fs::read_to_string(&service_path).map_err(|source| io_error(&service_path, source))?;
        let table: toml::Table = toml::from_str(&existing)
            .map_err(|error| UpdateError::Parse(format!("existing {SERVICE_FILE}: {error}")))?;
        if table.get("version").is_none() {
            let (migrated, _) = migrate_service_toml(&existing)
                .map_err(|error| UpdateError::Parse(error.to_string()))?;
            let encoded = toml::to_string_pretty(&migrated)
                .map_err(|error| UpdateError::Parse(error.to_string()))?;
            writes.push((SERVICE_FILE.to_owned(), encoded.as_bytes().to_vec()));
            encoded
        } else {
            existing
        }
    } else if let Some(release_bytes) = config_assets.get(SERVICE_FILE) {
        let text = document_text(SERVICE_FILE, release_bytes)?.to_owned();
        writes.push((SERVICE_FILE.to_owned(), release_bytes.clone()));
        text
    } else {
        return Err(UpdateError::Host(format!(
            "{SERVICE_FILE} missing from both data root and release"
        )));
    };

    if service_path.is_file() {
        if let Some(release_bytes) = config_assets.get(SERVICE_FILE) {
            let release_text = document_text(SERVICE_FILE, release_bytes)?;
            if let Some(merged) = merge_release_dns_pin_hosts(&effective_service, release_text)? {
                if let Some(entry) = writes.iter_mut().find(|(name, _)| name == SERVICE_FILE) {
                    entry.1 = merged.as_bytes().to_vec();
                } else {
                    writes.push((SERVICE_FILE.to_owned(), merged.as_bytes().to_vec()));
                }
                effective_service = merged;
            }
        }
    }

    let effective_strategies = if let Some(release_bytes) = config_assets.get(STRATEGIES_FILE) {
        let text = document_text(STRATEGIES_FILE, release_bytes)?.to_owned();
        writes.push((STRATEGIES_FILE.to_owned(), release_bytes.clone()));
        text
    } else {
        let path = data_root.join(STRATEGIES_FILE);
        fs::read_to_string(&path).map_err(|source| io_error(&path, source))?
    };

    let user_domains = adpi_config::read_user_domains(data_root)
        .map_err(|error| UpdateError::Parse(format!("pre-validation failed: {error}")))?;
    let effective_domains = if let Some(release_bytes) = config_assets.get(DOMAINS_FILE) {
        let release_text = document_text(DOMAINS_FILE, release_bytes)?;
        let existing_rules = load_existing_domain_rules(data_root)?;
        if let Some(merged) =
            merge_release_domain_priorities(&existing_rules, release_text, &effective_strategies)?
        {
            writes.push((DOMAINS_FILE.to_owned(), merged.as_bytes().to_vec()));
            merged
        } else {
            writes.push((DOMAINS_FILE.to_owned(), release_bytes.clone()));
            release_text.to_owned()
        }
    } else {
        let path = data_root.join(DOMAINS_FILE);
        fs::read_to_string(&path).map_err(|source| io_error(&path, source))?
    };

    let (mut bundle, _) = ConfigBundle::from_toml_sources(
        &effective_service,
        &effective_domains,
        &effective_strategies,
        user_domains.as_deref(),
    )
    .map_err(|error| UpdateError::Parse(format!("pre-validation failed: {error}")))?;
    bundle.service.resolve_learning();
    validate_bundle(&bundle)
        .map_err(|error| UpdateError::Parse(format!("pre-validation failed: {error}")))?;

    let sync_active = data_root.join(ACTIVE_FILE_NAME).is_file();
    Ok(PreparedDataRootUpdate {
        data_root: data_root.to_path_buf(),
        _lock: lock,
        writes,
        sync_active,
    })
}

fn backup_data_root(
    prepared: &PreparedDataRootUpdate,
    backup_dir: &Path,
) -> Result<DataRootBackup, UpdateError> {
    fs::create_dir_all(backup_dir).map_err(|source| io_error(backup_dir, source))?;
    let mut entries = Vec::new();
    for name in [
        SERVICE_FILE,
        DOMAINS_FILE,
        STRATEGIES_FILE,
        ACTIVE_FILE_NAME,
    ] {
        let source = prepared.data_root.join(name);
        let existed = source.is_file();
        if existed {
            let dest = backup_dir.join(name);
            fs::copy(&source, &dest).map_err(|source_err| io_error(&source, source_err))?;
            fs::OpenOptions::new()
                .write(true)
                .open(&dest)
                .and_then(|file| file.sync_all())
                .map_err(|source_err| io_error(&dest, source_err))?;
        }
        entries.push(DataBackupEntry {
            name: name.to_owned(),
            existed,
            written: prepared
                .writes
                .iter()
                .find(|(written, _)| written == name)
                .map(|(_, bytes)| sha256(bytes)),
        });
    }
    Ok(DataRootBackup {
        data_root: prepared.data_root.clone(),
        backup_dir: backup_dir.to_path_buf(),
        entries,
    })
}

fn apply_data_root_update(prepared: PreparedDataRootUpdate) -> Result<(), UpdateError> {
    let PreparedDataRootUpdate {
        data_root,
        _lock,
        writes,
        sync_active,
    } = prepared;
    for (name, bytes) in writes {
        write_atomic(&data_root.join(name), &bytes)?;
    }
    // Release our DirectoryLock before FileConfigStore::reload_from_sources()
    // acquires its own DirectoryLock; UpdateLock still serializes the updater.
    drop(_lock);
    if sync_active {
        let store = FileConfigStore::open(&data_root, Arc::new(SystemClock::new()))
            .map_err(|error| UpdateError::Host(format!("cannot open config store: {error}")))?;
        store
            .reload_from_sources()
            .map_err(|error| UpdateError::Host(format!("cannot reload active.toml: {error}")))?;
    }
    Ok(())
}

fn restore_data_root(backup: &DataRootBackup) -> Result<(), UpdateError> {
    let _lock = DirectoryLock::acquire(&backup.data_root).map_err(|error| {
        UpdateError::Host(format!(
            "cannot lock data root {} for rollback: {error}",
            backup.data_root.display()
        ))
    })?;
    for entry in &backup.entries {
        let target = backup.data_root.join(&entry.name);
        let current = match fs::read(&target) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&target, error)),
        };
        // Preserve changes made after the updater wrote its version.
        if entry.written != Some(sha256(&current)) {
            continue;
        }
        if entry.existed {
            let source = backup.backup_dir.join(&entry.name);
            let bytes = fs::read(&source).map_err(|err| io_error(&source, err))?;
            write_atomic(&target, &bytes)?;
        } else if target.is_file() {
            fs::remove_file(&target).map_err(|err| io_error(&target, err))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod path_validation_tests {
    use super::*;

    struct NoopTransport;

    impl ReleaseTransport for NoopTransport {
        fn get(&mut self, _request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
            unreachable!("stage must reject invalid staging_root before transport is called")
        }
    }

    #[test]
    fn stage_and_install_reject_relative_roots_and_non_directory_paths() {
        let metadata = ReleaseMetadata {
            version: ReleaseVersion::new(0, 2, 0),
            channel: ReleaseChannel::Stable,
            assets: Vec::new(),
            checksums: BTreeMap::new(),
            attestation: Attestation {
                predicate_type: String::new(),
                subjects: Vec::new(),
                signature: String::new(),
            },
        };
        let mut client = ReleaseClient::new(NoopTransport);
        let stage_err = client
            .stage(&metadata, Path::new("relative-staging"), &FailClosedTrust)
            .unwrap_err();
        assert!(
            matches!(stage_err, UpdateError::Host(ref msg) if msg.contains("staging root") && msg.contains("must be an absolute path")),
            "unexpected error: {stage_err:?}"
        );
        assert!(!Path::new("relative-staging").exists());

        let plan = UpdatePlan::new(
            ReleaseVersion::new(0, 1, 0),
            ReleaseVersion::new(0, 2, 0),
            PathBuf::from("unused"),
        )
        .unwrap();
        let mut installer = InstallRoot::new("relative-install");
        let lock_err = installer.acquire_update_lock().unwrap_err();
        assert!(
            matches!(lock_err, UpdateError::Host(ref msg) if msg.contains("install root") && msg.contains("must be an absolute path")),
            "unexpected error: {lock_err:?}"
        );
        assert!(!Path::new("relative-install").exists());

        let install_err = installer.install(&plan).unwrap_err();
        assert!(
            matches!(install_err, UpdateError::Host(ref msg) if msg.contains("install root") && msg.contains("must be an absolute path")),
            "unexpected error: {install_err:?}"
        );
        assert!(!Path::new("relative-install").exists());

        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "adpi-update-dir-validation-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&base).unwrap();
        let file_path = base.join("not-a-dir");
        fs::write(&file_path, b"file").unwrap();

        assert!(validate_plain_local_dir(
            &base.join("missing/child"),
            "install root",
            DirPresence::MayBeCreated
        )
        .is_ok());
        let traversal_err = validate_plain_local_dir(
            &base.join("missing").join("..").join("sub"),
            "install root",
            DirPresence::MayBeCreated,
        )
        .unwrap_err();
        assert!(
            matches!(traversal_err, UpdateError::Host(ref msg) if msg.contains("must not contain '.' or '..' components")),
            "unexpected error: {traversal_err:?}"
        );
        assert!(
            validate_plain_local_dir(&file_path, "install root", DirPresence::MayBeCreated)
                .is_err()
        );
        assert!(validate_plain_local_dir(
            &file_path.join("child"),
            "staging root",
            DirPresence::MayBeCreated
        )
        .is_err());
        assert!(validate_plain_local_dir(
            &base.join("missing"),
            "data root",
            DirPresence::MustExist
        )
        .is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn uninstall_display_version_args_match_setup_registry_contract() {
        let version = ReleaseVersion::new(1, 1, 3);
        assert_eq!(
            uninstall_display_version_query_args(),
            [
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI",
            ]
        );
        assert_eq!(
            uninstall_display_version_update_args(&version),
            [
                "add",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI",
                "/v",
                "DisplayVersion",
                "/t",
                "REG_SZ",
                "/d",
                "1.1.3",
                "/f",
            ]
        );
    }

    #[test]
    fn should_sync_uninstall_version_requires_setup_executable() {
        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "adpi-update-display-version-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&base).unwrap();
        assert!(!should_sync_uninstall_version(&base));
        fs::write(base.join("adpi-setup.exe"), b"setup").unwrap();
        assert!(should_sync_uninstall_version(&base));
        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(any(windows, test))]
const UNINSTALL_REGISTRY_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdaptiveDPI";

/// Only synchronize the Windows Uninstall entry when the updater runs inside a
/// Setup-managed install root (which contains `adpi-setup.exe`). This prevents
/// portable installs and unit tests in temporary directories from touching HKLM.
fn should_sync_uninstall_version(install_root: &Path) -> bool {
    install_root.join("adpi-setup.exe").is_file()
}

#[cfg(any(windows, test))]
fn uninstall_display_version_query_args() -> [&'static str; 2] {
    ["query", UNINSTALL_REGISTRY_KEY]
}

#[cfg(any(windows, test))]
fn uninstall_display_version_update_args(version: &ReleaseVersion) -> [String; 9] {
    [
        "add".to_owned(),
        UNINSTALL_REGISTRY_KEY.to_owned(),
        "/v".to_owned(),
        "DisplayVersion".to_owned(),
        "/t".to_owned(),
        "REG_SZ".to_owned(),
        "/d".to_owned(),
        version.to_string(),
        "/f".to_owned(),
    ]
}

#[cfg(windows)]
fn sync_uninstall_display_version(version: &ReleaseVersion) -> Result<(), UpdateError> {
    let exists = std::process::Command::new("reg.exe")
        .args(uninstall_display_version_query_args())
        .output()
        .map_err(|error| UpdateError::Host(format!("reg.exe query failed: {error}")))?;
    if !exists.status.success() {
        return Ok(());
    }
    let output = std::process::Command::new("reg.exe")
        .args(uninstall_display_version_update_args(version))
        .output()
        .map_err(|error| {
            UpdateError::Host(format!("reg.exe add DisplayVersion failed: {error}"))
        })?;
    if !output.status.success() {
        return Err(UpdateError::Host(format!(
            "reg.exe add DisplayVersion exited with status {}",
            output.status
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn sync_uninstall_display_version(_version: &ReleaseVersion) -> Result<(), UpdateError> {
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod handoff_tests {
    use super::*;
    use crate::FakeControl;

    const FUTURE_STRATEGIES: &str = "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\nfuture_flag = true\n\n[strategies.parameters]\nsplit_offset = 1\n";
    const VALID_STRATEGIES: &str = "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_offset = 1\n";
    const VALID_DOMAINS: &str = "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    const VALID_SERVICE: &str = "version = 1\n";

    struct AcceptingHandoffTrust;
    impl AttestationTrust for AcceptingHandoffTrust {
        fn verify(
            &self,
            _statement: &AttestationStatement,
            signature: &str,
        ) -> Result<(), UpdateError> {
            if signature == "valid-sig" {
                Ok(())
            } else {
                Err(UpdateError::AttestationSignatureRejected {
                    reason: "invalid signature".to_owned(),
                })
            }
        }
    }

    struct MapTransport(BTreeMap<String, Vec<u8>>);
    impl ReleaseTransport for MapTransport {
        fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
            let body =
                self.0.get(&request.url).cloned().ok_or_else(|| {
                    UpdateError::Transport(format!("missing route {}", request.url))
                })?;
            Ok(HttpResponse::ok(body))
        }
    }

    struct HealthyProbe;
    impl SelfTestProbe for HealthyProbe {
        fn self_test(&self, _version: &ReleaseVersion) -> Result<(), UpdateError> {
            Ok(())
        }
    }

    fn temp_handoff_dir(tag: &str) -> PathBuf {
        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("adpi-handoff-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_release(
        strategies: &str,
        signature: &str,
    ) -> (ReleaseMetadata, BTreeMap<String, Vec<u8>>) {
        let version = ReleaseVersion::new(2, 0, 0);
        let files: [(&str, &[u8]); 5] = [
            ("adpi-cli.exe", b"cli-v2"),
            ("adpi-service.exe", b"svc-v2"),
            ("service.toml", VALID_SERVICE.as_bytes()),
            ("domains.toml", VALID_DOMAINS.as_bytes()),
            ("strategies.toml", strategies.as_bytes()),
        ];
        let mut assets = Vec::new();
        let mut checksums = BTreeMap::new();
        let mut subjects = Vec::new();
        let mut routes = BTreeMap::new();
        for (name, body) in files {
            let url = format!(
                "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v{version}/{name}"
            );
            let digest = sha256(body);
            assets.push(ReleaseAsset {
                name: name.to_owned(),
                url: url.clone(),
                size: body.len() as u64,
            });
            checksums.insert(name.to_owned(), digest);
            subjects.push(AttestationSubject {
                name: name.to_owned(),
                sha256: digest,
            });
            routes.insert(url, body.to_vec());
        }
        let metadata = ReleaseMetadata {
            version,
            channel: ReleaseChannel::Stable,
            assets,
            checksums,
            attestation: Attestation {
                predicate_type: "https://github.com/RomaFka28/AdaptiveDPI/release-attestation/v1"
                    .to_owned(),
                subjects,
                signature: signature.to_owned(),
            },
        };
        (metadata, routes)
    }

    #[test]
    fn stage_for_handoff_accepts_future_toml_field_while_stage_rejects_it() {
        let root = temp_handoff_dir("future-toml");
        let staging = root.join(".update-staging");
        let (metadata, routes) = build_release(FUTURE_STRATEGIES, "valid-sig");

        let mut strict = ReleaseClient::new(MapTransport(routes.clone()));
        assert!(matches!(
            strict.stage(&metadata, &staging, &AcceptingHandoffTrust),
            Err(UpdateError::InvalidConfig(_))
        ));

        let mut handoff = ReleaseClient::new(MapTransport(routes));
        let staged = handoff
            .stage_for_handoff(&metadata, &staging, &AcceptingHandoffTrust)
            .expect("stage_for_handoff must defer config schema parsing");
        assert!(staged.directory.join(RELEASE_MANIFEST_FILE).is_file());
        assert_eq!(
            staged.asset_path("adpi-cli.exe"),
            Some(staged.directory.join("adpi-cli.exe").as_path())
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_staged_attempt_rejects_tampering_bad_sig_missing_manifest_and_bad_toml() {
        let root = temp_handoff_dir("verify-reject");
        let staging = root.join(".update-staging");
        let (metadata, routes) = build_release(VALID_STRATEGIES, "valid-sig");
        let mut client = ReleaseClient::new(MapTransport(routes));
        let staged = client
            .stage_for_handoff(&metadata, &staging, &AcceptingHandoffTrust)
            .expect("stage_for_handoff succeeds");

        // Baseline valid attempt passes.
        let (verified_meta, verified_map) =
            verify_staged_attempt(&staged.directory, &AcceptingHandoffTrust)
                .expect("valid attempt");
        assert_eq!(verified_meta.version, metadata.version);
        assert_eq!(verified_map.len(), 5);

        // Missing release.json fails.
        let missing_dir = root.join("missing");
        fs::create_dir_all(&missing_dir).unwrap();
        assert!(verify_staged_attempt(&missing_dir, &AcceptingHandoffTrust).is_err());

        // Invalid signature fails.
        let mut bad_sig = metadata.clone();
        bad_sig.attestation.signature = "forged".to_owned();
        let bad_sig_dir = root.join("bad-sig");
        fs::create_dir_all(&bad_sig_dir).unwrap();
        fs::write(
            bad_sig_dir.join(RELEASE_MANIFEST_FILE),
            bad_sig.to_json_bytes().unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verify_staged_attempt(&bad_sig_dir, &AcceptingHandoffTrust),
            Err(UpdateError::AttestationSignatureRejected { .. })
        ));

        // Tampered asset bytes fail SHA-256 verification.
        let tampered_path = staged.directory.join("adpi-cli.exe");
        let orig = fs::read(&tampered_path).unwrap();
        fs::write(&tampered_path, b"evil!!").unwrap();
        assert!(matches!(
            verify_staged_attempt(&staged.directory, &AcceptingHandoffTrust),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
        fs::write(&tampered_path, orig).unwrap();

        // Invalid TOML fails config validation.
        let (bad_toml_meta, bad_toml_routes) = build_release(FUTURE_STRATEGIES, "valid-sig");
        let mut bad_client = ReleaseClient::new(MapTransport(bad_toml_routes));
        let bad_staged = bad_client
            .stage_for_handoff(&bad_toml_meta, &staging, &AcceptingHandoffTrust)
            .expect("stage_for_handoff allows future TOML");
        assert!(matches!(
            verify_staged_attempt(&bad_staged.directory, &AcceptingHandoffTrust),
            Err(UpdateError::InvalidConfig(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_release_accepts_release_manifest_file_in_staged_dir() {
        let root = temp_handoff_dir("install-accepts-release-json");
        let install_root = root.join("install");
        let staging = install_root.join(".update-staging");
        fs::create_dir_all(&install_root).unwrap();
        fs::write(install_root.join("adpi-service.exe"), b"svc-v1").unwrap();
        fs::write(install_root.join("adpi-cli.exe"), b"cli-v1").unwrap();
        fs::write(
            install_root.join(INSTALL_STATE_FILE),
            serde_json::json!({ "version": "1.0.0", "channel": "stable" }).to_string(),
        )
        .unwrap();

        let (metadata, routes) = build_release(VALID_STRATEGIES, "valid-sig");
        let mut client = ReleaseClient::new(MapTransport(routes));
        let staged = client
            .stage_for_handoff(&metadata, &staging, &AcceptingHandoffTrust)
            .expect("stage_for_handoff succeeds");
        assert!(staged.directory.join(RELEASE_MANIFEST_FILE).is_file());

        let (verified_meta, verified) =
            verify_staged_attempt(&staged.directory, &AcceptingHandoffTrust).expect("verified");
        let plan = UpdatePlan::with_verified(
            ReleaseVersion::new(1, 0, 0),
            verified_meta.version,
            staged.directory.clone(),
            verified,
        )
        .expect("plan builds");
        let installer =
            InstallRoot::new(&install_root).with_running_image(install_root.join("adpi-cli.exe"));
        let mut host = ServiceUpdateHost::new(FakeControl::new(), installer, HealthyProbe);
        let report =
            apply_update(&mut host, &plan).expect("release.json must not trigger UnrecordedAsset");
        assert_eq!(report.status, UpdateStatus::Installed);
        assert_eq!(report.installed_version, ReleaseVersion::new(2, 0, 0));

        let _ = fs::remove_dir_all(&root);
    }
}
