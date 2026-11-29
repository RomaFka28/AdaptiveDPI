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
//! This build ships FailClosedTrust only, because a real Ed25519/RSA verifier
//! would require a new dependency and a pinned release key. Until the
//! production verifier is wired, every update is refused before download.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use adpi_config::{ConfigBundle, DomainsFile, ServiceConfig, StrategiesFile, SCHEMA_VERSION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ServiceControl, ServiceError, ServiceHost, ServiceState};

/// Channel the service is allowed to install from.
pub const STABLE_CHANNEL: &str = "stable";
/// GitHub endpoint that returns the latest published release.
pub const LATEST_STABLE_RELEASE_URL: &str =
    "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest";
/// Asset name of the signed release manifest.
pub const RELEASE_MANIFEST_ASSET: &str = "release.json";
/// Asset name of the staging manifest written next to downloaded files.
pub const STAGED_MANIFEST_FILE: &str = "staged.json";
/// File that records the installed version inside the install root.
pub const INSTALL_STATE_FILE: &str = "install.json";
/// Directory with the previous version kept for rollback.
pub const UPDATE_BACKUP_DIR: &str = ".update-backup";
/// Lock file held by the single active updater of an install root.
pub const UPDATE_LOCK_FILE: &str = ".update.lock";
/// GitHub repository that publishes AdaptiveDPI releases.
pub const RELEASE_REPOSITORY: &str = "RomaFka28/AdaptiveDPI";
/// Prefix every GitHub-hosted release asset of that repository must use.
const GITHUB_RELEASE_DOWNLOAD_PREFIX: &str =
    "https://github.com/RomaFka28/AdaptiveDPI/releases/download/";

/// Maximum accepted size of the release index or manifest.
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum accepted size of one downloaded asset.
const MAX_ASSET_BYTES: usize = 32 * 1024 * 1024;
/// Hosts allowed for release manifests and assets.
const ALLOWED_ASSET_HOSTS: [&str; 2] = ["github.com", "objects.githubusercontent.com"];

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Internal SHA-256 implementation.
///
/// The updater needs a digest without pulling a hashing crate into the
/// dependency graph. The implementation is checked against the FIPS 180-4
/// known-answer vectors in the unit tests below.
mod sha256 {
    use super::Sha256Digest;

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// Hashes bytes with SHA-256.
    pub(super) fn digest(bytes: &[u8]) -> Sha256Digest {
        let mut state: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];

        let mut message = Vec::with_capacity(bytes.len() + 72);
        message.extend_from_slice(bytes);
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        let bit_len = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .wrapping_mul(8);
        message.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in message.chunks_exact(64) {
            let mut schedule = [0u32; 64];
            for (slot, word) in schedule.iter_mut().zip(chunk.chunks_exact(4)) {
                *slot = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
            }
            for index in 16..64 {
                let w15 = schedule[index - 15];
                let w2 = schedule[index - 2];
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                schedule[index] = schedule[index - 16]
                    .wrapping_add(s0)
                    .wrapping_add(schedule[index - 7])
                    .wrapping_add(s1);
            }

            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for (&word, &constant) in schedule.iter().zip(K.iter()) {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let choice = (e & f) ^ ((!e) & g);
                let temp1 = h
                    .wrapping_add(s1)
                    .wrapping_add(choice)
                    .wrapping_add(constant)
                    .wrapping_add(word);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let majority = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(majority);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
            state[5] = state[5].wrapping_add(f);
            state[6] = state[6].wrapping_add(g);
            state[7] = state[7].wrapping_add(h);
        }

        let mut bytes = [0u8; 32];
        for (slot, word) in bytes.chunks_exact_mut(4).zip(state.iter()) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        Sha256Digest(bytes)
    }
}

/// Hashes bytes with SHA-256.
///
/// Exposed so release tooling and tests can build checksums with the same
/// implementation the updater verifies against.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    sha256::digest(bytes)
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
        for (slot, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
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
    /// Declared size in bytes; zero means not declared.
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

/// One HTTP GET request issued by the release client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// Absolute URL.
    pub url: String,
}

impl HttpRequest {
    /// Creates a GET request for url.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self { url: url.into() }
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
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseIndexAsset>,
}

#[derive(Deserialize)]
struct ReleaseIndexAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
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
}

impl StagedRelease {
    /// Returns the staged asset with the given name.
    #[must_use]
    pub fn asset(&self, name: &str) -> Option<&StagedAsset> {
        self.assets.iter().find(|asset| asset.name == name)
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
        let body = self.get_bytes(&url, MAX_MANIFEST_BYTES)?;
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
        let manifest_url = manifest.browser_download_url.clone();
        check_release_asset_url(RELEASE_MANIFEST_ASSET, &manifest_url)?;

        let body = self.get_bytes(&manifest_url, MAX_MANIFEST_BYTES)?;
        let metadata = ReleaseMetadata::from_json(&body)?;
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
            if asset.size != 0 && indexed.size != 0 && asset.size != indexed.size {
                return Err(UpdateError::AssetSizeMismatch {
                    name: asset.name.clone(),
                    declared: indexed.size,
                    actual: asset.size,
                });
            }
        }
        metadata.validate()?;
        Ok(metadata)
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
        metadata.validate()?;
        trust.verify(
            &metadata.attestation_statement(),
            &metadata.attestation.signature,
        )?;

        let mut downloads = Vec::with_capacity(metadata.assets.len());
        for asset in &metadata.assets {
            let kind = classify_asset(&asset.name)?;
            let response = self.get_bytes(&asset.url, MAX_ASSET_BYTES)?;
            let actual = u64::try_from(response.len()).unwrap_or(u64::MAX);
            if asset.size != 0 && asset.size != actual {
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

        validate_config_assets(&downloads)?;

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

        let mut assets = Vec::with_capacity(downloads.len());
        let mut records = Vec::with_capacity(downloads.len());
        for download in downloads {
            let path = directory.join(&download.name);
            write_atomic(&path, &download.body)?;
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
        let encoded = serde_json::to_vec_pretty(&manifest)
            .map_err(|error| UpdateError::Parse(error.to_string()))?;
        write_atomic(&directory.join(STAGED_MANIFEST_FILE), &encoded)?;

        Ok(StagedRelease {
            version: metadata.version,
            channel: metadata.channel,
            directory,
            assets,
        })
    }

    fn get_bytes(&mut self, url: &str, limit: usize) -> Result<Vec<u8>, UpdateError> {
        let response = self.transport.get(&HttpRequest::get(url))?;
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

fn check_release_asset_url(name: &str, url: &str) -> Result<(), UpdateError> {
    let rejected = |reason: &str| UpdateError::AssetUrlRejected {
        name: name.to_owned(),
        url: format!("{url} ({reason})"),
    };
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| rejected("only https is allowed"))?;
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or_else(|| rejected("missing host"))?;
    if host.contains('@') {
        return Err(rejected("userinfo is not allowed"));
    }
    if !ALLOWED_ASSET_HOSTS.contains(&host) {
        return Err(rejected("host is not a GitHub release host"));
    }
    if host == "github.com" && !url.starts_with(GITHUB_RELEASE_DOWNLOAD_PREFIX) {
        return Err(rejected(
            "path is not the pinned AdaptiveDPI release download path",
        ));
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
            AssetKind::ServiceExecutable | AssetKind::CliExecutable => {}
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
        let file: ServiceConfig = parse_document("service.toml", &download.body)?;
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
    if plan.is_current() {
        return Ok(UpdateReport {
            status: UpdateStatus::UpToDate,
            previous_version: plan.current,
            installed_version: plan.current,
            rollback: RollbackOutcome::NotNeeded,
        });
    }

    host.enter_maintenance()?;
    if let Err(error) = host.stop_service() {
        let _ = host.leave_maintenance();
        return Err(error);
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

    host.leave_maintenance()?;
    Ok(UpdateReport {
        status: UpdateStatus::Installed,
        previous_version: plan.current,
        installed_version: plan.target,
        rollback: RollbackOutcome::NotNeeded,
    })
}

fn rollback<Host: UpdateHost>(
    host: &mut Host,
    plan: &UpdatePlan,
    cause: UpdateError,
) -> UpdateReport {
    let reason = cause.to_string();
    let _ = host.stop_service();
    match host.restore_previous(plan) {
        Ok(()) => match host.start_service() {
            Ok(()) => {
                let _ = host.leave_maintenance();
                UpdateReport {
                    status: UpdateStatus::RolledBack,
                    previous_version: plan.current,
                    installed_version: plan.current,
                    rollback: RollbackOutcome::Restored {
                        version: plan.current,
                        reason,
                    },
                }
            }
            Err(error) => UpdateReport {
                status: UpdateStatus::RollbackFailed,
                previous_version: plan.current,
                installed_version: plan.current,
                rollback: RollbackOutcome::Failed {
                    reason,
                    error: format!("previous version restored but failed to start: {error}"),
                },
            },
        },
        Err(error) => UpdateReport {
            status: UpdateStatus::RollbackFailed,
            previous_version: plan.current,
            installed_version: plan.target,
            rollback: RollbackOutcome::Failed {
                reason,
                error: error.to_string(),
            },
        },
    }
}

struct InstallBackup {
    directory: PathBuf,
    existed: Vec<String>,
    installed: Vec<String>,
    previous_state: Option<Vec<u8>>,
}

/// RAII guard of the cross-process update lock.
///
/// Dropping the guard removes the lock file, so every error path releases it.
pub struct UpdateLock {
    path: PathBuf,
    note: String,
}

impl UpdateLock {
    /// Returns the lock file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        // Remove only our own lock, never a lock that a newer updater created.
        if let Ok(bytes) = fs::read(&self.path) {
            if String::from_utf8_lossy(&bytes) == self.note {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// File-backed install root for own artifacts.
///
/// The installer copies staged files into one flat install root, keeps the
/// replaced files under UPDATE_BACKUP_DIR and records the installed version in
/// INSTALL_STATE_FILE. Payload is verified against the digests carried by the
/// in-process plan; staged.json and the staged directory are untrusted resume
/// metadata. A create-new lock file in the root admits one updater at a time.
pub struct InstallRoot {
    root: PathBuf,
    backup: Option<InstallBackup>,
    lock: Option<UpdateLock>,
}

impl InstallRoot {
    /// Opens an install root; the directory is created on the first install.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            backup: None,
            lock: None,
        }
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
        fs::create_dir_all(&self.root).map_err(|source| io_error(&self.root, source))?;
        let path = self.update_lock_path();
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                let note = format!("pid={}\n", std::process::id());
                let written = file
                    .write_all(note.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(source) = written {
                    let _ = fs::remove_file(&path);
                    return Err(io_error(&path, source));
                }
                self.lock = Some(UpdateLock { path, note });
                Ok(())
            }
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                Err(UpdateError::UpdateBusy { path })
            }
            Err(source) => Err(io_error(&path, source)),
        }
    }

    /// Reads the recorded installed version.
    pub fn installed_state(&self) -> Result<Option<InstallState>, UpdateError> {
        let path = self.root.join(INSTALL_STATE_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let state: InstallState = serde_json::from_slice(&bytes).map_err(|error| {
                    UpdateError::Parse(format!(
                        "{} is not a valid install state: {error}",
                        path.display()
                    ))
                })?;
                Ok(Some(state))
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(io_error(&path, source)),
        }
    }

    /// Replaces own artifacts with the staged release.
    ///
    /// Payload is verified against the digests carried by the in-process plan,
    /// so a staged directory rewritten after stage() cannot be installed.
    /// staged.json is read only as untrusted resume metadata and never supplies
    /// a digest.
    pub fn install(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.acquire_update_lock()?;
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

        fs::create_dir_all(&self.root).map_err(|source| io_error(&self.root, source))?;
        let backup_dir = self
            .root
            .join(UPDATE_BACKUP_DIR)
            .join(plan.target.to_string());
        fs::create_dir_all(&backup_dir).map_err(|source| io_error(&backup_dir, source))?;

        let mut existed = Vec::new();
        for (name, _) in &verified {
            let target = self.root.join(name);
            if target.is_file() {
                let backup = backup_dir.join(name);
                fs::copy(&target, &backup).map_err(|source| io_error(&target, source))?;
                existed.push(name.clone());
            }
        }
        let installed: Vec<String> = verified.iter().map(|(name, _)| name.clone()).collect();
        self.backup = Some(InstallBackup {
            directory: backup_dir,
            existed,
            installed,
            previous_state,
        });

        let write = (|| -> Result<(), UpdateError> {
            for (name, body) in &verified {
                write_atomic(&self.root.join(name), body)?;
            }
            let state = InstallState {
                version: plan.target,
                channel: ReleaseChannel::Stable,
            };
            let encoded = serde_json::to_vec_pretty(&state)
                .map_err(|error| UpdateError::Parse(error.to_string()))?;
            write_atomic(&state_path, &encoded)
        })();
        if let Err(error) = write {
            let _ = self.restore();
            return Err(error);
        }
        Ok(())
    }

    /// Restores the previous version from the last backup.
    ///
    /// Without a backup this is a no-op, which keeps the state machine working
    /// when the failure happened before anything was replaced.
    pub fn restore(&mut self) -> Result<(), UpdateError> {
        let Some(backup) = self.backup.take() else {
            return Ok(());
        };
        for name in &backup.existed {
            let source = backup.directory.join(name);
            let target = self.root.join(name);
            fs::copy(&source, &target).map_err(|error| io_error(&target, error))?;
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
        let state_path = self.root.join(INSTALL_STATE_FILE);
        match backup.previous_state {
            Some(bytes) => write_atomic(&state_path, &bytes),
            None => {
                if state_path.is_file() {
                    fs::remove_file(&state_path).map_err(|error| io_error(&state_path, error))?;
                }
                Ok(())
            }
        }
    }
}

/// Reads the install record that a rollback must restore.
///
/// A missing file means "nothing installed"; any other read failure or a
/// corrupt document fails the install instead of silently dropping the record.
fn read_previous_install_state(path: &Path) -> Result<Option<Vec<u8>>, UpdateError> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice::<InstallState>(&bytes).map_err(|error| {
                UpdateError::Parse(format!(
                    "{} is not a valid install state: {error}",
                    path.display()
                ))
            })?;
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

fn reject_unrecorded_files(directory: &Path, plan: &UpdatePlan) -> Result<(), UpdateError> {
    let entries = fs::read_dir(directory).map_err(|source| io_error(directory, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| io_error(directory, source))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == STAGED_MANIFEST_FILE {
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
}

/// Real adapter that drives the service lifecycle and the install root.
pub struct ServiceUpdateHost<Control: ServiceControl, Probe: SelfTestProbe> {
    service: ServiceHost<Control>,
    installer: InstallRoot,
    probe: Probe,
}

impl<Control: ServiceControl, Probe: SelfTestProbe> ServiceUpdateHost<Control, Probe> {
    /// Creates the adapter around a service control, an install root and a probe.
    pub fn new(control: Control, installer: InstallRoot, probe: Probe) -> Self {
        Self {
            service: ServiceHost::new(control),
            installer,
            probe,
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
}

fn host_error(error: ServiceError) -> UpdateError {
    UpdateError::Host(error.to_string())
}

impl<Control: ServiceControl, Probe: SelfTestProbe> UpdateHost
    for ServiceUpdateHost<Control, Probe>
{
    fn enter_maintenance(&mut self) -> Result<(), UpdateError> {
        // Serialize updaters before the service is stopped or files change.
        self.installer.acquire_update_lock()?;
        match self.service.state() {
            ServiceState::Stopped | ServiceState::Paused => Ok(()),
            ServiceState::Running => self.service.pause().map_err(host_error),
            ServiceState::Stopping => Err(UpdateError::Host(
                "service is stopping and cannot enter maintenance".to_owned(),
            )),
        }
    }

    fn stop_service(&mut self) -> Result<(), UpdateError> {
        self.service.stop().map_err(host_error)
    }

    fn install_release(&mut self, plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.installer.install(plan)
    }

    fn start_service(&mut self) -> Result<(), UpdateError> {
        self.service.start().map_err(host_error)
    }

    fn self_test(&mut self, version: &ReleaseVersion) -> Result<(), UpdateError> {
        self.probe.self_test(version)
    }

    fn restore_previous(&mut self, _plan: &UpdatePlan) -> Result<(), UpdateError> {
        self.installer.restore()
    }

    fn leave_maintenance(&mut self) -> Result<(), UpdateError> {
        if self.service.state() == ServiceState::Paused {
            return self.service.resume().map_err(host_error);
        }
        Ok(())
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
    let temp = directory.join(format!(".{name}.{}.{sequence}.tmp", std::process::id()));

    let outcome = (|| -> io::Result<()> {
        let mut file = fs::File::create(&temp)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        sha256(bytes).to_string()
    }

    #[test]
    fn sha256_matches_fips_known_answers() {
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn digest_hex_round_trip() {
        let digest = sha256(b"abc");
        assert_eq!(Sha256Digest::parse_hex(&digest.to_hex()).unwrap(), digest);
        assert_eq!(digest.as_bytes().len(), 32);
        assert!(Sha256Digest::parse_hex("00").is_err());
    }

    #[test]
    fn version_parsing_is_strict() {
        assert_eq!(
            ReleaseVersion::parse("v0.2.1").unwrap(),
            ReleaseVersion::new(0, 2, 1)
        );
        assert!(ReleaseVersion::parse("0.2").is_err());
        assert!(ReleaseVersion::parse("0.2.1.4").is_err());
        assert!(ReleaseVersion::parse("0.2.1-beta").is_err());
        assert!(ReleaseVersion::parse("zero.2.1").is_err());
    }

    #[test]
    fn statement_covers_version_channel_and_digests() {
        let digest = sha256(b"exe");
        let statement = AttestationStatement {
            version: ReleaseVersion::new(0, 2, 0),
            channel: ReleaseChannel::Stable,
            subjects: vec![AttestationSubject {
                name: "adpi-service.exe".to_owned(),
                sha256: digest,
            }],
        };
        let text = String::from_utf8(statement.canonical_bytes()).unwrap();
        assert!(text.starts_with("adaptivedpi-attestation-v1\n"));
        assert!(text.contains("version=0.2.0\n"));
        assert!(text.contains("channel=stable\n"));
        assert!(text.contains(&format!("sha256={digest}\n")));
    }
}
