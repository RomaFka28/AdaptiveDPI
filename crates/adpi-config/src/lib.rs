//! Versioned configuration schema, validation and atomic apply for AdaptiveDPI.
//!
//! The crate owns the three TOML documents shipped in config/ and the store
//! that validates a candidate bundle before it can become active. Applying a
//! bundle replaces one persisted snapshot through a temporary file, fsync and
//! rename, so a failed write leaves the previous configuration in place.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::PathBuf;

use adpi_model::ConfigVersion;

pub mod clash_verge;
pub mod diff;
pub mod migrate;
pub mod schema;
pub mod store;
pub mod validate;

/// Read access to the active configuration version.
pub use adpi_core::traits::ConfigStore as ConfigVersionProvider;

pub use clash_verge::{
    classify_domain_group, collect_direct_rules, collect_target_rules, detect_fallback_group,
    inspect_clash_profile, patch_clash_profile, patch_clash_profile_with_fallback,
    restore_clash_profile, select_health_check_url, ClashFallbackPatchOutcome, ClashPatchError,
    ClashPatchOutcome, ClashProfileStatus, ClashRestoreOutcome, ClashServiceGroup,
    CLASH_ADAPTIVE_GROUP_NAME, CLASH_BLOCK_BEGIN, CLASH_BLOCK_END, CLASH_GROUP_BLOCK_BEGIN,
    CLASH_GROUP_BLOCK_END,
};

pub use diff::{diff_bundles, ConfigDiff};
pub use migrate::migrate_service_toml;
pub use schema::{
    canonical_domain_pattern, canonical_rule_pattern, load_domains_file, parse_domains_file,
    parse_user_domains, quic_capture_enabled, read_user_domains, validate_local_config_path,
    voice_capture_enabled, BreakerConfig, ConfigBundle, DnsPinConfig, DomainRule, DomainsFile,
    FilterConfig, LearningProvenance, LimitsConfig, QueueConfig, QuicAction, QuicConfig,
    QuicFakeConfig, QuicMode, RiskLevel, RuleAction, ServiceConfig, StartMode, StrategiesFile,
    StrategyConfig, StrategyParameters, StrategyStep, UpdateMode, UpdatePolicy, UpdateSource,
    VoiceConfig, VoiceFakeConfig, VoiceFakeMode, ALLOWED_TCP_PORTS, DISCORD_OPTIONAL_TCP_PORTS,
    DNS_PIN_MAX_HOSTS, DNS_PIN_MAX_REFRESH_SECONDS, DNS_PIN_MIN_REFRESH_SECONDS, DOMAINS_FILE,
    DOMAINS_USER_FILE, MVP_TCP_PORTS, QUIC_FAKE_MAX_REPEATS, QUIC_FAKE_MAX_TTL,
    QUIC_FRAGMENT_MAX_BYTES, QUIC_FRAGMENT_MIN_BYTES, SCHEMA_VERSION, SERVICE_FILE,
    STRATEGIES_FILE, VOICE_FAKE_MAX_DELAY_MS, VOICE_FAKE_MAX_REPEATS, VOICE_FAKE_MAX_TTL,
};
pub use store::{
    ConfigStore, DirectoryLock, FileConfigStore, ReloadReport, SystemClock, ACTIVE_FILE_NAME,
    LOCK_FILE_NAME,
};
pub use validate::{
    strategy_step_parameter_names, validate_bundle, ValidationCode, ValidationError,
    ValidationIssue,
};

/// Files the updater may leave in the install root.
///
/// Shared by the updater (the writer) and the installer (the uninstall
/// allow-list), so a rename cannot silently make an interrupted update block
/// removal. The updater keeps its `install.json` in the install root; the
/// installer record of the same name lives in the data root.
pub const UPDATE_LOCK_FILE: &str = ".update.lock";

/// Directory of previous versions kept for rollback by the updater.
pub const UPDATE_BACKUP_DIR: &str = ".update-backup";

/// Staging directory inside the install root for a downloaded release.
pub const UPDATE_STAGING_DIR: &str = ".update-staging";

/// Install-state document written by the updater into the install root.
pub const UPDATE_STATE_FILE: &str = "install.json";

/// Installing service binary, also written into the install root by an update.
pub const SERVICE_BINARY_FILE: &str = "adpi-service.exe";

/// Command-line binary the updater installs beside the service.
pub const CLI_BINARY_FILE: &str = "adpi-cli.exe";

/// WinDivert package verifier script shipped next to the CLI.
pub const VERIFIER_SCRIPT_FILE: &str = "verify-windivert-package.ps1";

/// Every payload file a successful update can leave in the install root.
///
/// The updater owns the install root, so it installs the service binary and
/// the CLI binary, the three flat configuration documents and the verifier
/// script. Uninstall must recognise exactly these names; a payload file it
/// did not know would either abort verification or survive the removal.
pub const UPDATE_PAYLOAD_FILES: [&str; 6] = [
    SERVICE_BINARY_FILE,
    SERVICE_FILE,
    DOMAINS_FILE,
    STRATEGIES_FILE,
    CLI_BINARY_FILE,
    VERIFIER_SCRIPT_FILE,
];

/// Result type used by configuration loading, validation and persistence.
pub type ConfigResult<T> = Result<T, ConfigError>;

/// Warning produced while migrating or validating a configuration.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConfigWarning {
    /// Stable machine-readable warning code.
    pub code: String,
    /// Human-readable explanation for the operator log.
    pub message: String,
}

impl ConfigWarning {
    /// Creates a warning from its code and message.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Failure while loading, validating or persisting configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// Reading or replacing a configuration file failed.
    Io {
        /// File or directory that could not be accessed.
        path: PathBuf,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// A document is not valid TOML or violates the schema.
    Parse {
        /// Logical file name used in diagnostics.
        file: &'static str,
        /// Parser message, including the offending field when available.
        message: String,
        /// One-based line of the offending token, when the parser reported a span.
        line: Option<usize>,
        /// One-based column of the offending token, when the parser reported a span.
        column: Option<usize>,
    },
    /// The document declares a schema version this build does not understand.
    UnsupportedVersion {
        /// Logical file name used in diagnostics.
        file: &'static str,
        /// Version found in the document.
        found: i64,
    },
    /// The persisted active snapshot cannot be read by this build.
    ///
    /// The file is preserved so the operator can restore a compatible snapshot
    /// or explicitly reset it according to docs/config-recovery.md.
    IncompatibleSnapshot {
        /// Path to the preserved active snapshot.
        path: PathBuf,
        /// Parser or schema-version explanation without user domain data.
        message: String,
    },
    /// Semantic validation rejected the candidate.
    Validation(ValidationError),
    /// The cooperative configuration lock is held by another process.
    Locked {
        /// Lock file that already exists.
        path: PathBuf,
    },
    /// Another writer replaced the persisted snapshot since this store opened it.
    StaleState {
        /// Snapshot path whose contents changed.
        path: PathBuf,
        /// Version this store expected to be persisted.
        expected_version: ConfigVersion,
        /// Explanation of the detected change.
        message: String,
    },
    /// The monotonic configuration version space is exhausted.
    VersionOverflow,
}

impl ConfigError {
    pub(crate) fn parse(file: &'static str, source: toml::de::Error, document: &str) -> Self {
        Self::parse_shifted(file, source, document, 0)
    }

    /// Like `ConfigError::parse`, but compensates for lines added to a legacy
    /// document before it was re-parsed.
    pub(crate) fn parse_shifted(
        file: &'static str,
        source: toml::de::Error,
        document: &str,
        line_shift: usize,
    ) -> Self {
        let (line, column) = source.span().map_or((None, None), |span| {
            let (line, column) = line_column(document, span.start);
            (Some(line.saturating_sub(line_shift).max(1)), Some(column))
        });
        Self::Parse {
            file,
            message: source.message().to_owned(),
            line,
            column,
        }
    }

    pub(crate) fn parse_message(file: &'static str, message: impl Into<String>) -> Self {
        Self::Parse {
            file,
            message: message.into(),
            line: None,
            column: None,
        }
    }
}

fn line_column(document: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(document.len());
    let prefix = document.get(..offset).unwrap_or(document);
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
    let column = document
        .get(line_start..offset)
        .map_or(1, |text| text.chars().count() + 1);
    (line, column)
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "configuration I/O failed for {}: {source}",
                path.display()
            ),
            Self::Parse {
                file,
                message,
                line,
                column,
            } => {
                write!(f, "{file} is not valid configuration: {message}")?;
                match (line, column) {
                    (Some(line), Some(column)) => write!(f, " (line {line}, column {column})"),
                    (Some(line), None) => write!(f, " (line {line})"),
                    _ => Ok(()),
                }
            }
            Self::Locked { path } => write!(
                f,
                "configuration is locked by another process: {}",
                path.display()
            ),
            Self::UnsupportedVersion { file, found } => {
                write!(f, "{file} declares unsupported schema version {found}")
            }
            Self::IncompatibleSnapshot { path, message } => write!(
                f,
                "configuration snapshot {} is incompatible with this build: {message}; see docs/config-recovery.md",
                path.display()
            ),
            Self::Validation(error) => write!(f, "configuration validation failed: {error}"),
            Self::StaleState {
                path,
                expected_version,
                message,
            } => write!(
                f,
                "configuration snapshot {} changed outside this store (expected version {expected_version}): {message}",
                path.display()
            ),
            Self::VersionOverflow => f.write_str("configuration version space is exhausted"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Validation(error) => Some(error),
            Self::Parse { .. }
            | Self::Locked { .. }
            | Self::UnsupportedVersion { .. }
            | Self::IncompatibleSnapshot { .. }
            | Self::StaleState { .. }
            | Self::VersionOverflow => None,
        }
    }
}

pub(crate) fn check_file_version(file: &'static str, version: u32) -> ConfigResult<()> {
    if version == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(ConfigError::UnsupportedVersion {
            file,
            found: i64::from(version),
        })
    }
}
