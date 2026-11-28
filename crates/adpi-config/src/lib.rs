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

pub mod migrate;
pub mod schema;
pub mod store;
pub mod validate;

pub use migrate::migrate_service_toml;
pub use schema::{
    BreakerConfig, ConfigBundle, DomainRule, DomainsFile, FilterConfig, LimitsConfig, QueueConfig,
    RiskLevel, RuleAction, ServiceConfig, StartMode, StrategiesFile, StrategyConfig, UpdateMode,
    UpdatePolicy, UpdateSource, DOMAINS_FILE, MVP_TCP_PORTS, SCHEMA_VERSION, SERVICE_FILE,
    STRATEGIES_FILE,
};
pub use store::{ConfigStore, FileConfigStore, ReloadReport, SystemClock, ACTIVE_FILE_NAME};
pub use validate::{validate_bundle, ValidationCode, ValidationError, ValidationIssue};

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
    },
    /// The document declares a schema version this build does not understand.
    UnsupportedVersion {
        /// Logical file name used in diagnostics.
        file: &'static str,
        /// Version found in the document.
        found: i64,
    },
    /// Semantic validation rejected the candidate.
    Validation(ValidationError),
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
    pub(crate) fn parse(file: &'static str, source: toml::de::Error) -> Self {
        Self::Parse {
            file,
            message: source.message().to_owned(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "configuration I/O failed for {}: {source}",
                path.display()
            ),
            Self::Parse { file, message } => {
                write!(f, "{file} is not valid configuration: {message}")
            }
            Self::UnsupportedVersion { file, found } => {
                write!(f, "{file} declares unsupported schema version {found}")
            }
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
            | Self::UnsupportedVersion { .. }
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
