//! Built-in protocol decoy patterns used by `seqovl` when
//! `SeqOvlPattern != SeqOvlPattern::Real`.
//!
//! All patterns are compiled-in `const` byte slices; no disk files are read.

/// Decoy byte pattern prepended ahead of segment 0 during sequence overlap.
///
/// When [`Self::Real`] is selected, overlap repeats real bytes from the
/// original payload before each boundary (legacy behavior). Any other variant
/// prepends `len` deterministic decoy bytes strictly below `RCV.NXT = seq`, so
/// RFC 9293 receivers trim them while middleboxes inspect the decoy prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SeqOvlPattern {
    /// Repeat real payload bytes before each split boundary (default).
    #[default]
    Real,
    /// Minimal TLS 1.2 ClientHello carrying `www.google.com`.
    Google,
    /// Minimal HTTP/1.1 GET request for `www.iana.org`.
    Iana,
    /// Minimal RFC 5389 STUN Binding Request header.
    Stun,
    /// All-zero padding bytes.
    Zero,
}

/// Minimal TLS 1.2 ClientHello with SNI `www.google.com` (75 bytes).
///
/// Record: type 0x16, version 0x0301, length 70 (0x0046).
/// Handshake: type 0x01, length 66 (0x000042).
/// Legacy version 0x0303, 32-byte deterministic random, empty session id,
/// single cipher suite TLS_AES_128_GCM_SHA256 (0x1301), null compression,
/// server_name extension for `www.google.com`.
const GOOGLE_TLS_CLIENT_HELLO: &[u8] = &[
    // TLS record header (5 bytes)
    0x16, 0x03, 0x01, 0x00, 0x46, // Handshake header (4 bytes)
    0x01, 0x00, 0x00, 0x42, // Legacy version TLS 1.2
    0x03, 0x03, // Client random (32 bytes)
    0x47, 0x4f, 0x4f, 0x47, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
    // Session ID length (0)
    0x00, // Cipher suites (length 2: 0x1301)
    0x00, 0x02, 0x13, 0x01, // Compression methods (length 1: null)
    0x01, 0x00, // Extensions length (23 = 0x0017)
    0x00, 0x17, // Extension: server_name (type 0x0000, length 19 = 0x0013)
    0x00, 0x00, 0x00, 0x13, // ServerNameList length (17 = 0x0011)
    0x00, 0x11, // NameType: host_name (0), length 14 (0x000e): "www.google.com"
    0x00, 0x00, 0x0e, b'w', b'w', b'w', b'.', b'g', b'o', b'o', b'g', b'l', b'e', b'.', b'c', b'o',
    b'm',
];

/// Minimal HTTP/1.1 GET request for `www.iana.org`.
const IANA_HTTP_GET: &[u8] = b"GET / HTTP/1.1\r\nHost: www.iana.org\r\n\r\n";

/// Valid RFC 5389 STUN Binding Request (20 bytes).
const STUN_BINDING_REQUEST: &[u8] = &[
    // Message type: Binding Request (0x0001)
    0x00, 0x01, // Message length: 0
    0x00, 0x00, // Magic cookie: 0x2112A442
    0x21, 0x12, 0xa4, 0x42, // Deterministic 96-bit transaction ID
    0x61, 0x64, 0x70, 0x69, 0x73, 0x74, 0x75, 0x6e, 0x30, 0x30, 0x30, 0x31,
];

impl SeqOvlPattern {
    /// Accepted configuration names for `seqovl_pattern`.
    pub const NAMES: [&'static str; 5] = ["real", "google", "iana", "stun", "zero"];

    /// Parses a configuration name into a [`SeqOvlPattern`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "real" => Some(Self::Real),
            "google" => Some(Self::Google),
            "iana" => Some(Self::Iana),
            "stun" => Some(Self::Stun),
            "zero" => Some(Self::Zero),
            _ => None,
        }
    }

    /// Returns the canonical configuration name of this pattern.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Real => "real",
            Self::Google => "google",
            Self::Iana => "iana",
            Self::Stun => "stun",
            Self::Zero => "zero",
        }
    }

    /// Generates exactly `len` deterministic decoy bytes for this pattern.
    ///
    /// Built-in protocol patterns are repeated cyclically up to `len`.
    #[must_use]
    pub fn fill(self, len: usize) -> Vec<u8> {
        if len == 0 {
            return Vec::new();
        }
        let template = match self {
            Self::Real | Self::Zero => return vec![0_u8; len],
            Self::Google => GOOGLE_TLS_CLIENT_HELLO,
            Self::Iana => IANA_HTTP_GET,
            Self::Stun => STUN_BINDING_REQUEST,
        };
        template.iter().copied().cycle().take(len).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_pattern_is_a_valid_client_hello() {
        assert_eq!(
            adpi_packet::extract_sni(GOOGLE_TLS_CLIENT_HELLO),
            Ok("www.google.com")
        );
    }

    #[test]
    fn stun_pattern_has_rfc5389_header() {
        assert_eq!(STUN_BINDING_REQUEST.len(), 20);
        assert_eq!(&STUN_BINDING_REQUEST[0..4], &[0x00, 0x01, 0x00, 0x00]);
        assert_eq!(&STUN_BINDING_REQUEST[4..8], &[0x21, 0x12, 0xa4, 0x42]);
    }

    #[test]
    fn fill_produces_exact_length_for_every_pattern() {
        for name in SeqOvlPattern::NAMES {
            let pattern = SeqOvlPattern::from_name(name).expect("known pattern");
            assert_eq!(pattern.name(), name);
            assert!(pattern.fill(0).is_empty());
            assert_eq!(pattern.fill(568).len(), 568);
        }
    }
}
