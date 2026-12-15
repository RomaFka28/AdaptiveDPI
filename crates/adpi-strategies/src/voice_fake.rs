//! Fake QUIC-looking datagrams for the Discord voice and Roblox RakNet bypass.
//!
//! Discord voice media (`19294..=19344`, `50000..=65535`) and Roblox RakNet
//! game traffic (`49152..=65535`) use plain UDP on high ports. On some
//! networks the provider drops those flows unless the flow is first seen as
//! something harmless, so the strategy sends a burst of QUIC v1 Initial
//! datagrams before the discovery or handshake packet. The real datagram is
//! never modified: the fakes are separate impostor packets and the original is
//! delivered exactly once after them.
//!
//! The payload is built locally: a 1200-byte Initial with a per-flow connection
//! ID and a decoy ClientHello. No third-party blob is shipped.

use adpi_model::DomainName;
use adpi_packet::PacketView;

use crate::plan::{self, OutPacket};
use crate::quic_fake::wrap_udp_with_id;
use crate::ProfileError;

/// UDP port ranges used by Discord voice and Roblox RakNet discovery/media.
///
/// The second range spans the IANA dynamic/ephemeral range `49152..=65535`,
/// covering both Roblox RakNet (`49152..=65535`) and Discord voice
/// (`50000..=65535`, where the historical narrow `50000..=50100` range missed
/// half the servers and hung on "Connecting to RTC"). Only discovery, STUN,
/// and RakNet offline handshake datagrams are faked; media and in-game data
/// keep the direct path.
pub const VOICE_PORT_RANGES: [(u16, u16); 2] = [(19_294, 19_344), (49_152, u16::MAX)];

/// RakNet offline message magic bytes (`00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78`).
const RAKNET_OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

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

/// Returns true for a destination port in the Discord voice or Roblox RakNet ranges.
#[must_use]
pub fn is_voice_port(port: u16) -> bool {
    VOICE_PORT_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&port))
}

/// Returns true for a Discord IP-discovery, STUN, or RakNet offline handshake datagram.
///
/// - Discord discovery: 74-byte message with type 1, length `0x46`, and no magic cookie.
/// - STUN: at least 20 bytes with the `0x2112a442` magic cookie at offset 4.
/// - RakNet offline handshake: `ID_OPEN_CONNECTION_REQUEST_1` (`0x05`) or
///   `ID_OPEN_CONNECTION_REQUEST_2` (`0x07`) with `RAKNET_OFFLINE_MAGIC` at `[1..17]`,
///   or `ID_UNCONNECTED_PING` (`0x01` / `0x02`) with `RAKNET_OFFLINE_MAGIC` at `[9..25]`.
///
/// Only these datagrams announce the flow, so only they need a decoy prefix;
/// voice media and regular RakNet in-game data packets pass untouched.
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
    if payload.len() >= 20
        && payload[0] & 0xc0 == 0
        && payload[1] != 0
        && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
    {
        return true;
    }
    if payload.len() >= 18
        && matches!(payload[0], 0x05 | 0x07)
        && payload[1..17] == RAKNET_OFFLINE_MAGIC
    {
        return true;
    }
    if payload.len() >= 25
        && matches!(payload[0], 0x01 | 0x02)
        && payload[9..25] == RAKNET_OFFLINE_MAGIC
    {
        return true;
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
    // Zapret gates the burst by L7: only Discord IP discovery, STUN, and RakNet
    // offline handshake datagrams are faked; ordinary media and in-game data
    // packets pass untouched. A fake burst in front of every media packet makes
    // the on-path filter reset the flow.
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
    use super::{is_discovery_payload, RAKNET_OFFLINE_MAGIC};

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

    fn raknet_open_request(id: u8) -> Vec<u8> {
        let mut payload = vec![0u8; 18];
        payload[0] = id;
        payload[1..17].copy_from_slice(&RAKNET_OFFLINE_MAGIC);
        payload[17] = 11;
        payload
    }

    fn raknet_unconnected_ping(id: u8) -> Vec<u8> {
        let mut payload = vec![0u8; 25];
        payload[0] = id;
        payload[1..9].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        payload[9..25].copy_from_slice(&RAKNET_OFFLINE_MAGIC);
        payload
    }

    #[test]
    fn voice_port_range_covers_the_whole_high_range() {
        // High range starts at 49152 (covering Roblox RakNet 49152..=65535 and
        // Discord voice 50000..=65535; the historical 50000..=50100 range
        // missed half the servers and hung on "Connecting to RTC").
        assert!(super::is_voice_port(49_152));
        assert!(!super::is_voice_port(49_151));
        assert!(super::is_voice_port(50_000));
        assert!(super::is_voice_port(50_101));
        assert!(super::is_voice_port(54_321));
        assert!(super::is_voice_port(65_535));
        assert!(super::is_voice_port(19_294));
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

    #[test]
    fn accepts_raknet_open_connection_requests() {
        assert!(is_discovery_payload(&raknet_open_request(0x05)));
        assert!(is_discovery_payload(&raknet_open_request(0x07)));
    }

    #[test]
    fn accepts_raknet_unconnected_ping() {
        assert!(is_discovery_payload(&raknet_unconnected_ping(0x01)));
        assert!(is_discovery_payload(&raknet_unconnected_ping(0x02)));
    }

    #[test]
    fn rejects_raknet_with_bad_magic_truncated_or_game_data() {
        let mut bad_open = raknet_open_request(0x05);
        bad_open[16] ^= 0xff;
        assert!(!is_discovery_payload(&bad_open), "bad magic on 0x05");

        let mut bad_open2 = raknet_open_request(0x07);
        bad_open2[1] ^= 0xff;
        assert!(!is_discovery_payload(&bad_open2), "bad magic on 0x07");

        let mut bad_ping = raknet_unconnected_ping(0x01);
        bad_ping[9] ^= 0xff;
        assert!(!is_discovery_payload(&bad_ping), "bad magic on 0x01");

        let mut bad_ping2 = raknet_unconnected_ping(0x02);
        bad_ping2[24] ^= 0xff;
        assert!(!is_discovery_payload(&bad_ping2), "bad magic on 0x02");

        let mut short_open = raknet_open_request(0x05);
        short_open.truncate(17);
        assert!(!is_discovery_payload(&short_open), "17-byte 0x05");

        let mut short_open2 = raknet_open_request(0x07);
        short_open2.truncate(17);
        assert!(!is_discovery_payload(&short_open2), "17-byte 0x07");

        let mut short_ping = raknet_unconnected_ping(0x01);
        short_ping.truncate(24);
        assert!(!is_discovery_payload(&short_ping), "24-byte 0x01");

        let mut short_ping2 = raknet_unconnected_ping(0x02);
        short_ping2.truncate(24);
        assert!(!is_discovery_payload(&short_ping2), "24-byte 0x02");

        let mut game_data = vec![0x84u8; 64];
        game_data[1] = 0x01;
        assert!(
            !is_discovery_payload(&game_data),
            "regular RakNet in-game data packet"
        );
    }
}
