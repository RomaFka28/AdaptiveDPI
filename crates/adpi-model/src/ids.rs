//! Stable identifiers used across configuration, IPC and audit records.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Identifier of a DPI strategy profile.
///
/// The value is an opaque label owned by the configuration layer; this crate
/// does not hard-code strategy names. It serializes as a plain JSON string.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StrategyId(String);

impl StrategyId {
    /// Creates an identifier from a string-like value.
    ///
    /// Emptiness and allowed characters are validated by the configuration
    /// layer, so tests and replay fixtures can use synthetic identifiers.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StrategyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for StrategyId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for StrategyId {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl AsRef<str> for StrategyId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Monotonic version of the active configuration.
///
/// Serialized as a plain JSON integer so IPC clients and audit logs can compare
/// versions without sharing Rust types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigVersion(u64);

impl ConfigVersion {
    /// Версия встроенной конфигурации до первого apply; первый apply пишет 2.
    pub const INITIAL: Self = Self(1);

    /// Creates a version from its numeric representation.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the numeric representation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ConfigVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<u64> for ConfigVersion {
    fn from(value: u64) -> Self {
        Self::new(value)
    }
}
