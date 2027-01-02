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

/// Fixed 16-byte decoy pre-packet emitted once at the start of a `PreJunk` burst.
pub const VOICE_PRE_PAYLOAD: [u8; 16] = [
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Fixed 64-byte zero-filled junk packet emitted in a `PreJunk` burst.
pub const JUNK_00_PAYLOAD: [u8; 64] = [0x00; 64];

/// Fixed 64-byte `0x01`-filled junk packet emitted in a `PreJunk` burst.
pub const JUNK_01_PAYLOAD: [u8; 64] = [0x01; 64];

/// Fake burst payload mode for voice/RakNet discovery datagrams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VoiceFakeMode {
    /// Emit `repeats` decoy QUIC v1 Initial datagrams.
    #[default]
    QuicInitial,
    /// Emit `VOICE_PRE_PAYLOAD` followed by `repeats` pairs of `JUNK_00_PAYLOAD` and `JUNK_01_PAYLOAD`.
    PreJunk,
}

/// Checked parameters of the Discord voice fake strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceFakeProfile {
    ttl: u8,
    repeats: u8,
    mode: VoiceFakeMode,
    delay_ms: u16,
}

impl VoiceFakeProfile {
    /// Maximum number of fake datagrams sent before one real packet.
    pub const MAX_REPEATS: u8 = 8;

    /// Maximum optional delay (milliseconds) after a `PreJunk` burst.
    pub const MAX_DELAY_MS: u16 = 50;

    /// Creates a profile with an explicit TTL and repeat count.
    ///
    /// # Errors
    ///
    /// A TTL of zero keeps the captured packet TTL; any other value is used as
    /// is. Returns `ProfileError::ZeroRepeats`/`RepeatsTooLarge` for a repeat
    /// count outside `1..=MAX_REPEATS`.
    pub fn new(ttl: u8, repeats: u8) -> Result<Self, ProfileError> {
        Self::with_mode(ttl, repeats, VoiceFakeMode::QuicInitial, 0)
    }

    /// Creates a profile with explicit burst mode and optional post-burst delay.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::ZeroRepeats`] / [`ProfileError::RepeatsTooLarge`]
    /// when `repeats` is outside `1..=MAX_REPEATS`, and
    /// [`ProfileError::InvalidVoiceDelay`] when `delay_ms > MAX_DELAY_MS` or
    /// when `delay_ms > 0` is used with [`VoiceFakeMode::QuicInitial`].
    pub fn with_mode(
        ttl: u8,
        repeats: u8,
        mode: VoiceFakeMode,
        delay_ms: u16,
    ) -> Result<Self, ProfileError> {
        if repeats == 0 {
            return Err(ProfileError::ZeroRepeats);
        }
        if repeats > Self::MAX_REPEATS {
            return Err(ProfileError::RepeatsTooLarge);
        }
        if delay_ms > Self::MAX_DELAY_MS {
            return Err(ProfileError::InvalidVoiceDelay);
        }
        if mode == VoiceFakeMode::QuicInitial && delay_ms > 0 {
            return Err(ProfileError::InvalidVoiceDelay);
        }
        Ok(Self {
            ttl,
            repeats,
            mode,
            delay_ms,
        })
    }

    /// Returns the IPv4 TTL of every fake datagram.
    #[must_use]
    pub const fn ttl(self) -> u8 {
        self.ttl
    }

    /// Returns how many fake datagrams (or junk pairs in `PreJunk`) are sent before one real packet.
    #[must_use]
    pub const fn repeats(self) -> u8 {
        self.repeats
    }

    /// Returns the fake burst payload mode.
    #[must_use]
    pub const fn mode(self) -> VoiceFakeMode {
        self.mode
    }

    /// Returns the optional delay in milliseconds between a `PreJunk` burst and the real packet.
    #[must_use]
    pub const fn delay_ms(self) -> u16 {
        self.delay_ms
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
    let Some(ipv4) = packet.ipv4() else {
        return Vec::new();
    };
    let ttl = if profile.ttl() == 0 {
        ipv4.ttl
    } else {
        profile.ttl()
    };
    let address = packet.addr().with_impostor(true);
    match profile.mode() {
        VoiceFakeMode::QuicInitial => {
            let body = decoy_initial_datagram(packet);
            if body.is_empty() {
                return Vec::new();
            }
            let Some(bytes) = wrap_udp_with_id(
                packet,
                udp.header.src_port,
                udp.header.dst_port,
                ttl,
                &body,
                Some(ipv4.identification),
            ) else {
                return Vec::new();
            };
            (0..profile.repeats())
                .map(|_| plan::fake(bytes.clone(), address))
                .collect()
        }
        VoiceFakeMode::PreJunk => {
            let base_id = ipv4.identification;
            let count = 1 + 2 * usize::from(profile.repeats());
            let mut fakes = Vec::with_capacity(count);
            let mut seq_idx: u16 = 0;
            for payload in std::iter::once(VOICE_PRE_PAYLOAD.as_slice()).chain(
                (0..profile.repeats())
                    .flat_map(|_| [JUNK_00_PAYLOAD.as_slice(), JUNK_01_PAYLOAD.as_slice()]),
            ) {
                let Some(bytes) = wrap_udp_with_id(
                    packet,
                    udp.header.src_port,
                    udp.header.dst_port,
                    ttl,
                    payload,
                    Some(base_id.wrapping_add(seq_idx)),
                ) else {
                    return Vec::new();
                };
                fakes.push(plan::fake(bytes, address));
                seq_idx = seq_idx.wrapping_add(1);
            }
            fakes
        }
    }
}

fn decoy_host() -> DomainName {
    DomainName::parse("discord.com").expect("static decoy host")
}

/// Deterministic 8-byte connection ID for the fake Initial.
fn flow_connection_id(packet: &PacketView<'_>) -> [u8; 8] {
    let Some(ipv4) = packet.ipv4() else {
        return [0; 8];
    };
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

    #[test]
    fn pre_junk_payloads_are_not_discovery() {
        assert!(!is_discovery_payload(&super::VOICE_PRE_PAYLOAD));
        assert!(!is_discovery_payload(&super::JUNK_00_PAYLOAD));
        assert!(!is_discovery_payload(&super::JUNK_01_PAYLOAD));
    }

    fn build_udp_packet(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut bytes = vec![0u8; total_len];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(total_len).expect("len").to_be_bytes());
        bytes[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = adpi_packet::IPPROTO_UDP;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 2]);
        bytes[16..20].copy_from_slice(&[198, 51, 100, 10]);
        bytes[20..22].copy_from_slice(&51_000u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&50_005u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp len").to_be_bytes());
        bytes[28..].copy_from_slice(payload);
        let csum = adpi_packet::ipv4_header_checksum(&bytes).expect("ipv4 csum");
        bytes[10..12].copy_from_slice(&csum.to_be_bytes());
        bytes
    }

    #[test]
    fn pre_junk_emits_exact_sequence_with_distinct_ip_ids_and_valid_checksums() {
        let addr = adpi_model::PacketAddr::outbound();
        let raw = build_udp_packet(&discovery());
        let view = adpi_packet::PacketView::parse(&raw, &addr).expect("parse");
        let base_id = view.ipv4().unwrap().identification;
        let profile = super::VoiceFakeProfile::with_mode(4, 2, super::VoiceFakeMode::PreJunk, 5)
            .expect("profile");
        assert_eq!(profile.mode(), super::VoiceFakeMode::PreJunk);
        assert_eq!(profile.delay_ms(), 5);

        let fakes = super::fake_datagrams(&view, profile);
        assert_eq!(fakes.len(), 5);
        let expected: [&[u8]; 5] = [
            &super::VOICE_PRE_PAYLOAD,
            &super::JUNK_00_PAYLOAD,
            &super::JUNK_01_PAYLOAD,
            &super::JUNK_00_PAYLOAD,
            &super::JUNK_01_PAYLOAD,
        ];
        for (idx, (fake, want)) in fakes.iter().zip(expected).enumerate() {
            assert!(fake.address.impostor);
            let parsed = adpi_packet::PacketView::parse(&fake.bytes, &fake.address).expect("parse");
            assert_eq!(
                u16::from_be_bytes([fake.bytes[10], fake.bytes[11]]),
                adpi_packet::ipv4_header_checksum(&fake.bytes).expect("ipv4 csum")
            );
            assert_eq!(parsed.ttl(), 4);
            assert_eq!(
                parsed.ipv4().unwrap().identification,
                base_id.wrapping_add(u16::try_from(idx).expect("idx"))
            );
            assert_eq!(parsed.udp().expect("udp").payload, want);
        }

        // Media packets stay direct even in PreJunk mode.
        let media = build_udp_packet(&[0x80; 64]);
        let media_view = adpi_packet::PacketView::parse(&media, &addr).expect("parse media");
        assert!(super::fake_datagrams(&media_view, profile).is_empty());
    }

    #[test]
    fn voice_fake_delay_validation_rejects_invalid_combinations() {
        assert_eq!(
            super::VoiceFakeProfile::with_mode(0, 2, super::VoiceFakeMode::QuicInitial, 1),
            Err(crate::ProfileError::InvalidVoiceDelay)
        );
        assert_eq!(
            super::VoiceFakeProfile::with_mode(
                0,
                2,
                super::VoiceFakeMode::PreJunk,
                super::VoiceFakeProfile::MAX_DELAY_MS + 1
            ),
            Err(crate::ProfileError::InvalidVoiceDelay)
        );
        let default = super::VoiceFakeProfile::new(0, 6).expect("default");
        assert_eq!(default.mode(), super::VoiceFakeMode::QuicInitial);
        assert_eq!(default.delay_ms(), 0);
    }
}
