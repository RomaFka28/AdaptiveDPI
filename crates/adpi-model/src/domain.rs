//! Canonical domain names extracted from TLS SNI or HTTP Host.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Maximum length of a DNS name in presentation form (RFC 1035).
const MAX_DOMAIN_LEN: usize = 253;

/// Maximum length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;

/// Reason a DomainName could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DomainError {
    /// The input was empty after removing one trailing dot.
    Empty,
    /// The input exceeded 253 bytes.
    TooLong,
    /// A label was empty, longer than 63 bytes, or used characters other than
    /// ASCII letters, digits and hyphen, or started or ended with a hyphen.
    InvalidLabel,
    /// The input contained non-ASCII characters. Internationalized names must
    /// be supplied in punycode (xn--) form.
    NonAscii,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "domain name is empty",
            Self::TooLong => "domain name is longer than 253 bytes",
            Self::InvalidLabel => "domain name contains an invalid label",
            Self::NonAscii => "domain name contains non-ASCII characters",
        };
        f.write_str(message)
    }
}

impl std::error::Error for DomainError {}

/// A normalized DNS host name.
///
/// Parsing lowercases ASCII, removes one trailing dot and rejects names that
/// cannot appear in a TLS SNI extension or an HTTP Host header. Equality,
/// ordering, hashing and serialization all use the canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

impl DomainName {
    /// Parses and normalizes a domain name.
    ///
    /// # Errors
    ///
    /// Returns DomainError when the input is empty, non-ASCII, longer than
    /// 253 bytes, or contains an invalid label.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.strip_suffix('.').unwrap_or(input);

        if trimmed.is_empty() {
            return Err(DomainError::Empty);
        }
        if !trimmed.is_ascii() {
            return Err(DomainError::NonAscii);
        }
        if trimmed.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::TooLong);
        }

        for label in trimmed.split('.') {
            let valid_chars = label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
            let valid_edges = !label.starts_with('-') && !label.ends_with('-');

            if label.is_empty() || label.len() > MAX_LABEL_LEN || !valid_chars || !valid_edges {
                return Err(DomainError::InvalidLabel);
            }
        }

        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the canonical lowercase name without a trailing dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DomainName {
    type Err = DomainError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl TryFrom<String> for DomainName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl TryFrom<&str> for DomainName {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<DomainName> for String {
    fn from(value: DomainName) -> Self {
        value.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
