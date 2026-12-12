//! Fake QUIC-looking datagrams for the Discord voice bypass.
//!
//! Discord voice media is plain UDP on a fixed set of high ports. On some
//! networks the provider drops those flows unless the flow is first seen as
//! something harmless, so the strategy sends a burst of QUIC v1 Initial
//! datagrams before the discovery packet. The real datagram is never modified:
//! the fakes are separate impostor packets and the original is delivered
//! exactly once after them.
//!
//! The payload is built locally: a 1200-byte Initial with a per-flow connection
//! ID and a decoy ClientHello. No third-party blob is shipped.

use adpi_model::DomainName;
use adpi_packet::PacketView;

use crate::plan::{self, OutPacket};
use crate::quic_fake::wrap_udp_with_id;
use crate::ProfileError;

/// Discord voice port ranges used by the client for discovery and media.
///
/// The second range spans the whole high range: voice servers assign the
/// media port anywhere in 50000..=65535, so the historical narrow
/// 50000..=50100 range missed half the servers and the client hung on
/// "Connecting to RTC" with no discovery reply ever decoyed. Only
/// discovery/STUN datagrams are faked; media keeps the direct path.
pub const VOICE_PORT_RANGES: [(u16, u16); 2] = [(19_294, 19_344), (50_000, u16::MAX)];

/// Checked parameters of the Discord voice fake strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceFakeProfile {
    ttl: u8,
    repeats: u8,
}

impl VoiceFakeProfile {
    /// Maximum number of fake datagrams sent before one real packet.
    pub const MAX_REPEATS: u8 = 8;

    /// Creates a profile with an explicit TTL and repeat count.
    ///
    /// # Errors
    ///
    /// A TTL of zero keeps the captured packet TTL; any other value is used as
    /// is. Returns `ProfileError::ZeroRepeats`/`RepeatsTooLarge` for a repeat
    /// count outside `1..=MAX_REPEATS`.
    pub fn new(ttl: u8, repeats: u8) -> Result<Self, ProfileError> {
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
    let body = decoy_initial_datagram(packet);
    if body.is_empty() {
        return Vec::new();
    }
    let ttl = if profile.ttl() == 0 {
        packet.ipv4().ttl
    } else {
        profile.ttl()
    };
    let Some(bytes) = wrap_udp_with_id(
        packet,
        udp.header.src_port,
        udp.header.dst_port,
        ttl,
        &body,
        Some(packet.ipv4().identification),
    ) else {
        return Vec::new();
    };
    let address = packet.addr().with_impostor(true);
    (0..profile.repeats())
        .map(|_| plan::fake(bytes.clone(), address))
        .collect()
}

fn decoy_host() -> DomainName {
    DomainName::parse("discord.com").expect("static decoy host")
}

/// Deterministic 8-byte connection ID for the fake Initial.
fn flow_connection_id(packet: &PacketView<'_>) -> [u8; 8] {
    let ipv4 = packet.ipv4();
    let Some(udp) = packet.udp() else {
        return [0; 8];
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
    seed.to_be_bytes()
}

/// Builds the decoy QUIC v1 Initial for one flow.
///
/// Returns an empty body when the Initial cannot be built; the caller then
/// forwards the original datagram unchanged (fail-open) and counts no fake.
fn decoy_initial_datagram(packet: &PacketView<'_>) -> Vec<u8> {
    let dcid = flow_connection_id(packet);
    crate::quic_fake::build_initial(&dcid, &decoy_host()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::is_discovery_payload;

    fn discovery() -> Vec<u8> {
        let mut payload = vec![0u8; 74];
        payload[1] = 0x01;
        payload[3] = 0x46;
        payload
    }

    fn stun() -> Vec<u8> {
        let mut payload = vec![0u8; 20];
        payload[1] = 0x01;
        payload[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        payload
    }

    #[test]
    fn voice_port_range_covers_the_whole_high_range() {
        // Voice servers are assigned ports across the whole high range, not
        // only 50000..=50100: a narrow range misses half the servers and the
        // client hangs on "Connecting to RTC" (zapret2 voice profile).
        assert!(super::is_voice_port(50_000));
        assert!(super::is_voice_port(50_101));
        assert!(super::is_voice_port(54_321));
        assert!(super::is_voice_port(65_535));
        assert!(!super::is_voice_port(49_999));
        assert!(!super::is_voice_port(19_345));
    }

    #[test]
    fn accepts_discord_discovery() {
        assert!(is_discovery_payload(&discovery()));
    }

    #[test]
    fn accepts_stun_binding() {
        assert!(is_discovery_payload(&stun()));
    }

    #[test]
    fn rejects_media_and_short_payloads() {
        assert!(!is_discovery_payload(&[]));
        assert!(!is_discovery_payload(&[0x80; 100]), "RTP media");
        let mut short_stun = vec![0u8; 19];
        short_stun[1] = 0x01;
        assert!(!is_discovery_payload(&short_stun), "19-byte STUN");
        let mut short_discovery = discovery();
        short_discovery.truncate(73);
        assert!(!is_discovery_payload(&short_discovery), "73-byte discovery");
    }

    #[test]
    fn stun_requires_the_magic_cookie() {
        let mut payload = stun();
        payload[4..8].copy_from_slice(&[0, 0, 0, 0]);
        assert!(!is_discovery_payload(&payload));
    }
}
