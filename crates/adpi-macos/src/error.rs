//! Error type shared by the macOS profile loader, migration and local proxy.

use std::fmt;
use std::io;
use std::path::PathBuf;

use adpi_config::ConfigError;

/// Failure while loading, validating or running the macOS prototype.
#[derive(Debug)]
pub enum MacError {
    /// Reading or writing a file failed.
    Io {
        /// File or directory that could not be accessed.
        path: PathBuf,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// A document is not valid TOML or violates its schema.
    Parse {
        /// Logical file name used in diagnostics.
        file: &'static str,
        /// Parser message without document contents.
        message: String,
    },
    /// A document declares a schema version this build does not understand.
    UnsupportedVersion {
        /// Logical file name used in diagnostics.
        file: &'static str,
        /// Version found in the document.
        found: i64,
    },
    /// Semantic validation rejected the configuration or request.
    Validation(String),
    /// Binding the loopback listener or spawning a worker failed.
    Runtime(String),
}

impl MacError {
    /// Wraps an I/O error with the affected path.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Maps a configuration-layer error without leaking document contents.
    #[must_use]
    pub fn from_config(error: ConfigError) -> Self {
        match error {
            ConfigError::Io { path, source } => Self::Io { path, source },
            ConfigError::Parse { file, message, .. } => Self::Parse {
                file: file_leak(file),
                message,
            },
            ConfigError::UnsupportedVersion { file, found } => Self::UnsupportedVersion {
                file: file_leak(file),
                found,
            },
            other => Self::Validation(other.to_string()),
        }
    }
}

/// Logical names are static strings in adpi-config; map a &str back to a
/// static label for diagnostics without extending the public error type.
fn file_leak(file: &str) -> &'static str {
    match file {
        "service.toml" => "service.toml",
        "domains.toml" => "domains.toml",
        "domains.user.toml" => "domains.user.toml",
        "strategies.toml" => "strategies.toml",
        "active.toml" => "active.toml",
        _ => "configuration",
    }
}

impl fmt::Display for MacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "I/O failed for {}: {source}", path.display()),
            Self::Parse { file, message } => write!(f, "{file} is not valid: {message}"),
            Self::UnsupportedVersion { file, found } => {
                write!(f, "{file} declares unsupported schema version {found}")
            }
            Self::Validation(message) => write!(f, "validation failed: {message}"),
            Self::Runtime(message) => write!(f, "runtime failure: {message}"),
        }
    }
}

impl std::error::Error for MacError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
