//! Canonical IPv4 CIDR prefixes used by IP rules.
//!
//! The runtime and the configuration parser share this type so a rule that
//! validates is exactly the rule that matches. Parsing is strict: IPv6,
//! overview notation, port syntax, surrounding whitespace, a prefix above 32
//! and an address whose host bits are set are rejected instead of being
//! silently normalized. A rule therefore always names the network address, and
//! [`Ipv4Cidr::to_string`] is the canonical form stored in the configuration.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Reason an IPv4 CIDR prefix was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrError {
    /// The input was empty.
    Empty,
    /// The input had leading or trailing whitespace.
    Whitespace,
    /// IPv6 or port syntax was supplied; both are outside the IPv4-only scope.
    NotIpv4,
    /// The input had no `/prefix` part.
    MissingPrefix,
    /// The address part was not a dotted-quad IPv4 address.
    InvalidAddress,
    /// The prefix part was not a canonical decimal number.
    InvalidPrefix,
    /// The prefix was larger than 32.
    PrefixOutOfRange,
    /// The address had host bits set inside the requested prefix.
    HostBitsSet,
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "IPv4 CIDR is empty",
            Self::Whitespace => "IPv4 CIDR has leading or trailing whitespace",
            Self::NotIpv4 => "IPv6 and port syntax are not supported; use an IPv4 CIDR",
            Self::MissingPrefix => "IPv4 rules must use CIDR notation 'address/prefix'",
            Self::InvalidAddress => "IPv4 CIDR address is not a dotted-quad IPv4 address",
            Self::InvalidPrefix => {
                "IPv4 CIDR prefix must be a decimal number without leading zeros"
            }
            Self::PrefixOutOfRange => "IPv4 CIDR prefix must be between 0 and 32",
            Self::HostBitsSet => {
                "IPv4 CIDR address has host bits set; use the network address of the prefix"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for CidrError {}

/// One canonical IPv4 prefix: a masked network address and a bit length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Parses a canonical IPv4 CIDR such as `203.0.113.0/24`.
    ///
    /// # Errors
    ///
    /// Returns [`CidrError`] for IPv6 or port syntax, a missing or malformed
    /// prefix, a prefix above 32, an invalid address, surrounding whitespace or
    /// an address with host bits set. The address is never normalized: a rule
    /// that says `203.0.113.7/24` is an operator error, not `203.0.113.0/24`.
    pub fn parse(input: &str) -> Result<Self, CidrError> {
        if input.is_empty() {
            return Err(CidrError::Empty);
        }
        if input.trim() != input {
            return Err(CidrError::Whitespace);
        }
        if input.contains(':') {
            return Err(CidrError::NotIpv4);
        }
        let Some((address, prefix)) = input.split_once('/') else {
            return Err(CidrError::MissingPrefix);
        };
        if address.is_empty() {
            return Err(CidrError::InvalidAddress);
        }
        if prefix.is_empty() || prefix.contains('/') {
            return Err(CidrError::InvalidPrefix);
        }
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(CidrError::InvalidPrefix);
        }
        if prefix.len() > 1 && prefix.starts_with('0') {
            return Err(CidrError::InvalidPrefix);
        }
        let prefix: u8 = prefix.parse().map_err(|_| CidrError::PrefixOutOfRange)?;
        if prefix > 32 {
            return Err(CidrError::PrefixOutOfRange);
        }
        let address: Ipv4Addr = address.parse().map_err(|_| CidrError::InvalidAddress)?;
        let bits = u32::from(address);
        let network = bits & Self::mask(prefix);
        if network != bits {
            return Err(CidrError::HostBitsSet);
        }
        Ok(Self { network, prefix })
    }

    /// Returns the masked network address as a host-order integer.
    #[must_use]
    pub const fn network(self) -> u32 {
        self.network
    }

    /// Returns the prefix length in bits, 0..=32.
    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    /// Returns true when `ip` belongs to this prefix.
    #[must_use]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix) == self.network
    }

    /// Returns true when the two prefixes share at least one address.
    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        self.contains(Ipv4Addr::from(other.network)) || other.contains(Ipv4Addr::from(self.network))
    }

    /// Returns true when every address of `self` is inside `other`.
    #[must_use]
    pub fn is_subset_of(self, other: Self) -> bool {
        self.prefix >= other.prefix && self.network & Self::mask(other.prefix) == other.network
    }

    /// Returns the network mask for a prefix length.
    #[must_use]
    const fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

#[cfg(test)]
mod tests {
    use super::{CidrError, Ipv4Cidr};

    fn cidr(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).expect("canonical CIDR parses")
    }

    #[test]
    fn canonical_forms_round_trip() {
        for text in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "203.0.113.0/24",
            "203.0.113.7/32",
        ] {
            assert_eq!(cidr(text).to_string(), text);
        }
    }

    #[test]
    fn host_bits_and_non_canonical_prefixes_are_rejected() {
        assert_eq!(cidr("0.0.0.0/0").prefix(), 0);
        assert_eq!(
            Ipv4Cidr::parse("203.0.113.7/24"),
            Err(CidrError::HostBitsSet)
        );
        assert_eq!(
            Ipv4Cidr::parse("203.0.113.0/33"),
            Err(CidrError::PrefixOutOfRange)
        );
        assert_eq!(
            Ipv4Cidr::parse("203.0.113.0/024"),
            Err(CidrError::InvalidPrefix)
        );
        assert_eq!(
            Ipv4Cidr::parse("203.0.113.0"),
            Err(CidrError::MissingPrefix)
        );
        assert_eq!(
            Ipv4Cidr::parse("203.0.113.0:443/24"),
            Err(CidrError::NotIpv4)
        );
        assert_eq!(Ipv4Cidr::parse("2001:db8::/32"), Err(CidrError::NotIpv4));
        assert_eq!(
            Ipv4Cidr::parse(" 203.0.113.0/24"),
            Err(CidrError::Whitespace)
        );
        assert_eq!(
            Ipv4Cidr::parse("203.0.113/24"),
            Err(CidrError::InvalidAddress)
        );
    }

    #[test]
    fn containment_and_prefix_relations_are_exact() {
        let wide = cidr("203.0.0.0/16");
        let narrow = cidr("203.0.113.0/24");
        let other = cidr("198.51.100.0/24");

        assert!(wide.contains("203.0.113.7".parse().expect("IPv4")));
        assert!(!narrow.contains("203.0.114.7".parse().expect("IPv4")));
        assert!(narrow.is_subset_of(wide));
        assert!(!wide.is_subset_of(narrow));
        assert!(wide.intersects(narrow));
        assert!(!wide.intersects(other));
        assert!(narrow.intersects(narrow));
    }
}
