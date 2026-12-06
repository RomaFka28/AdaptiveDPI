//! Fake QUIC-looking datagrams for the opt-in Discord voice bypass.
//!
//! Discord voice media is plain UDP on a fixed set of high ports. On some
//! networks the provider drops those flows unless the flow is first seen as
//! something harmless, so the strategy sends a burst of encapsulated
//! QUIC short-header datagrams before the real media packet. The real datagram
//! is never modified: the fakes are separate impostor packets and the original
//! is delivered exactly once after them.
//!
//! The payload is a locally generated 1200-byte short-header datagram, not a
//! copy of a third-party blob: the deterministic body is derived from the flow
//! addresses, so repeated packets of one call share the same shape while
//! different calls differ.

use adpi_packet::PacketView;

use crate::plan::{self, OutPacket};
use crate::quic_fake::wrap_udp;
use crate::ProfileError;

/// Discord voice port ranges used by the client for discovery and media.
pub const VOICE_PORT_RANGES: [(u16, u16); 2] = [(19_294, 19_344), (50_000, 50_100)];

/// Size of the fake datagram body, matching a typical QUIC short-header packet.
const VOICE_FAKE_LEN: usize = 1200;

/// Checked parameters of the Discord voice fake strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceFakeProfile {
    ttl: u8,
    repeats: u8,
}

impl VoiceFakeProfile {
    /// TTL used when a profile does not name one explicitly.
    pub const DEFAULT_TTL: u8 = 3;

    /// Maximum accepted TTL.
    pub const MAX_TTL: u8 = 8;

    /// Maximum number of fake datagrams sent before one real packet.
    pub const MAX_REPEATS: u8 = 8;

    /// Creates a profile with an explicit TTL and repeat count.
    ///
    /// # Errors
    ///
    /// Returns `ProfileError::ZeroTtl`/`TtlTooLarge` for a TTL outside
    /// `1..=MAX_TTL` and `ProfileError::ZeroRepeats`/`RepeatsTooLarge` for a
    /// repeat count outside `1..=MAX_REPEATS`.
    pub fn new(ttl: u8, repeats: u8) -> Result<Self, ProfileError> {
        if ttl == 0 {
            return Err(ProfileError::ZeroTtl);
        }
        if ttl > Self::MAX_TTL {
            return Err(ProfileError::TtlTooLarge);
        }
        if repeats == 0 {
            return Err(ProfileError::ZeroRepeats);
        }
        if repeats > Self::MAX_REPEATS {
            return Err(ProfileError::RepeatsTooLarge);
        }
        Ok(Self { ttl, repeats })
    }

    /// Returns the IPv4 TTL of every fake datagram.
    #[must_use]
    pub const fn ttl(self) -> u8 {
        self.ttl
    }

    /// Returns how many fake datagrams are sent before one real packet.
    #[must_use]
    pub const fn repeats(self) -> u8 {
        self.repeats
    }
}

/// Returns true for a destination port of the Discord voice ranges.
#[must_use]
pub fn is_voice_port(port: u16) -> bool {
    VOICE_PORT_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&port))
}

/// Returns true for a Discord IP-discovery or STUN datagram.
///
/// Discord discovery is a 74-byte message with type 1 and length 0x46 and no
/// magic cookie; STUN carries the 0x2112a442 cookie at offset 4. Only these
/// datagrams announce the flow, so only they need a decoy prefix.
#[must_use]
pub fn is_discovery_payload(payload: &[u8]) -> bool {
    if payload.len() >= 74
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[2] == 0x00
        && payload[3] == 0x46
    {
        return true;
    }
    if payload.len() >= 20 && payload[0] & 0xc0 == 0 && payload[1] != 0 {
        return payload[4..8] == [0x21, 0x12, 0xa4, 0x42];
    }
    false
}

/// Builds the fake burst for one captured outbound voice datagram.
///
/// Returns an empty vector for anything that is not a UDP packet to a voice
/// port, so the caller keeps the original datagram only. The caller must still
/// deliver the original exactly once.
#[must_use]
pub fn fake_datagrams(packet: &PacketView<'_>, profile: VoiceFakeProfile) -> Vec<OutPacket> {
    let Some(udp) = packet.udp() else {
        return Vec::new();
    };
    if !is_voice_port(udp.header.dst_port) {
        return Vec::new();
    }
    // Zapret gates the burst by L7: only Discord IP discovery and STUN
    // datagrams are faked, ordinary media packets pass untouched. A fake burst
    // in front of every media packet makes the on-path filter reset the flow.
    if !is_discovery_payload(udp.payload) {
        return Vec::new();
    }
    let body = short_header_datagram(packet);
    let Some(bytes) = wrap_udp(
        packet,
        udp.header.src_port,
        udp.header.dst_port,
        profile.ttl(),
        &body,
    ) else {
        return Vec::new();
    };
    let address = packet.addr().with_impostor(true);
    (0..profile.repeats())
        .map(|_| plan::fake(bytes.clone(), address))
        .collect()
}

/// Builds the deterministic QUIC short-header body for one flow.
///
/// The first byte keeps the short-header form with a two-byte packet number
/// (`0xc5`); the rest is an FNV-1a stream over the flow tuple. A DPI that
/// classifies by the QUIC header sees a valid short-header packet, while the
/// bytes stay stateless and reproducible for the same flow.
fn short_header_datagram(packet: &PacketView<'_>) -> Vec<u8> {
    let ipv4 = packet.ipv4();
    let Some(udp) = packet.udp() else {
        return Vec::new();
    };
    let mut seed = 0xcbf2_9ce4_8422_2325_u64;
    for byte in ipv4
        .src
        .octets()
        .iter()
        .chain(ipv4.dst.octets().iter())
        .chain(udp.header.src_port.to_be_bytes().iter())
        .chain(udp.header.dst_port.to_be_bytes().iter())
    {
        seed ^= u64::from(*byte);
        seed = seed.wrapping_mul(0x0000_0100_0000_01b3);
    }

    let mut body = Vec::with_capacity(VOICE_FAKE_LEN);
    body.push(0xc5);
    while body.len() < VOICE_FAKE_LEN {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        for byte in seed.to_le_bytes() {
            if body.len() == VOICE_FAKE_LEN {
                break;
            }
            body.push(byte);
        }
    }
    body
}
