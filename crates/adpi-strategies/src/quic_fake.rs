//! Fake QUIC v1 Initial datagrams for UDP/443 decoys.
//!
//! The builder produces structurally valid client Initial datagrams that
//! carry a decoy ClientHello with the configured server name. Each datagram is
//! an IPv4/UDP packet with correct checksums and the profile TTL, padded to the
//! RFC 9000 minimum of 1200 bytes of QUIC payload, encrypted and header
//! protected with the RFC 9001 v1 client Initial keys of a deterministic
//! destination connection ID.
//!
//! The fakes are impostor packets: they are sent separately and never replace
//! or modify the real captured datagram. Repeats send the same datagram several
//! times, because one copy can be lost before the on-path equipment sees it.

use adpi_model::DomainName;
use adpi_packet::{
    checksum16, parse_quic_initial,
    quic_crypto::{
        aes128_gcm_seal, aes128_header_protection_mask, quic_nonce, quic_v1_client_initial_keys,
    },
    sum16, PacketView, QUIC_INITIAL_MIN_DATAGRAM_LEN, QUIC_VERSION_1, UDP_MIN_HEADER_LEN,
};

use crate::fake_tls::expand_random;
use crate::ipfrag::IpFragProfile;
use crate::plan::{self, OutPacket, TransformPlan};
use crate::udplen::UdpLenProfile;
use crate::ProfileError;

/// Destination port of the opt-in QUIC capture.
const QUIC_PORT: u16 = 443;
/// Length of the deterministic destination connection ID.
const QUIC_DCID_LEN: usize = 8;
/// Packet number length used by the fake Initial.
const QUIC_PN_LEN: usize = 2;
/// Length of the AES-128-GCM authentication tag.
const QUIC_TAG_LEN: usize = 16;
/// Frame type of a CRYPTO frame.
const QUIC_CRYPTO_FRAME: u64 = 0x06;
/// Fixed long-header Initial header before the length field and packet number.
///
/// First byte, version, destination ID length and value, source ID length
/// (zero), and token length (zero).
const QUIC_HEADER_LEN: usize = 1 + 4 + 1 + QUIC_DCID_LEN + 1 + 1;
/// Length of the client random inside the decoy ClientHello.
const CLIENT_RANDOM_LEN: usize = 32;

/// Checked parameters of the fake QUIC Initial strategy.
///
/// The fake host is normalized by DomainName and the TTL and repeat count are
/// validated by the constructor, so the builder never receives an impossible
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicFakeProfile {
    fake_host: DomainName,
    ttl: u8,
    repeats: u8,
}

impl QuicFakeProfile {
    /// TTL used when a profile does not name one explicitly.
    pub const DEFAULT_TTL: u8 = 3;

    /// Maximum accepted TTL.
    ///
    /// A fake below eight hops is seen by on-path equipment but normally does
    /// not reach the server, so it cannot become a duplicate at the peer.
    pub const MAX_TTL: u8 = 8;

    /// Maximum accepted number of identical copies.
    pub const MAX_REPEATS: u8 = 8;

    /// Creates a profile with a decoy host, TTL and repeat count.
    ///
    /// # Errors
    ///
    /// Returns `ProfileError::ZeroTtl` or `ProfileError::TtlTooLarge` for a TTL
    /// outside 1..=8, and `ProfileError::ZeroRepeats` or
    /// `ProfileError::RepeatsTooLarge` for a repeat count outside 1..=8.
    pub fn new(fake_host: DomainName, ttl: u8, repeats: u8) -> Result<Self, ProfileError> {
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
        Ok(Self {
            fake_host,
            ttl,
            repeats,
        })
    }

    /// Returns the decoy server name.
    #[must_use]
    pub const fn fake_host(&self) -> &DomainName {
        &self.fake_host
    }

    /// Returns the IPv4 TTL of every fake datagram.
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        self.ttl
    }

    /// Returns how many identical copies are sent.
    #[must_use]
    pub const fn repeats(&self) -> u8 {
        self.repeats
    }
}

/// Builds the fake datagrams for one captured outbound UDP/443 packet.
///
/// Returns an empty vector when the packet is not a parsed UDP datagram or
/// targets another port, so the caller keeps the original datagram only. Every
/// returned packet is marked as an impostor and carries the capture metadata of
/// the original with the impostor flag set. The original bytes are never
/// modified.
#[must_use]
pub fn fake_initial(packet: &PacketView<'_>, profile: &QuicFakeProfile) -> Vec<OutPacket> {
    let Some(bytes) = build_datagram(packet, profile.fake_host(), profile.ttl()) else {
        return Vec::new();
    };
    let address = packet.addr().with_impostor(true);
    (0..profile.repeats())
        .map(|_| plan::fake(bytes.clone(), address))
        .collect()
}

/// Applies UDP padding to a captured datagram using `udplen`.
#[must_use]
pub fn apply_udp_padding(packet: &PacketView<'_>, udplen: &UdpLenProfile) -> TransformPlan {
    udplen.apply(packet)
}

/// Fragments an outbound UDP/QUIC Initial datagram at `pos_udp`.
///
/// Only fragments packets targeting UDP port 443 whose payload parses as a
/// valid QUIC Initial datagram. Falls back to a fail-open Direct plan when
/// `pos_udp` is invalid, the packet is not a QUIC Initial on port 443, or the
/// packet cannot be fragmented.
#[must_use]
pub fn fragment_quic_initial(
    packet: &PacketView<'_>,
    pos_udp: usize,
    disorder: bool,
) -> TransformPlan {
    let Some(udp) = packet.udp() else {
        return TransformPlan::direct_view(packet);
    };
    if udp.header.dst_port != QUIC_PORT || parse_quic_initial(udp.payload).is_err() {
        return TransformPlan::direct_view(packet);
    }
    match IpFragProfile::new(None, Some(pos_udp), disorder) {
        Ok(profile) => profile.apply(packet),
        Err(_) => TransformPlan::direct_view(packet),
    }
}

/// Builds one complete IPv4/UDP fake Initial datagram.
fn build_datagram(packet: &PacketView<'_>, sni: &DomainName, ttl: u8) -> Option<Vec<u8>> {
    let udp = packet.udp()?;
    if udp.header.dst_port != QUIC_PORT {
        return None;
    }
    let dcid = connection_id(packet);
    let datagram = build_initial(&dcid, sni)?;
    wrap_udp(
        packet,
        udp.header.src_port,
        udp.header.dst_port,
        ttl,
        &datagram,
    )
}

/// Builds one QUIC Initial packet padded to the minimum datagram size.
///
/// Shared with the voice decoy: a captured Discord packet cannot be replayed
/// (its keys are session-specific), so the decoy is a locally generated Initial
/// that is structurally identical to what zapret sends.
pub(crate) fn build_initial(dcid: &[u8; QUIC_DCID_LEN], sni: &DomainName) -> Option<Vec<u8>> {
    let hello = build_client_hello(sni, expand_random(seed(dcid, sni)))?;
    let mut frames = Vec::new();
    write_varint(QUIC_CRYPTO_FRAME, &mut frames)?;
    write_varint(0, &mut frames)?;
    write_varint(u64::try_from(hello.len()).ok()?, &mut frames)?;
    frames.extend_from_slice(&hello);

    // Grow the PADDING tail until the whole QUIC datagram reaches the minimum.
    // The length varint width depends on the value it encodes, so recompute it
    // on every step instead of assuming two bytes.
    let mut plaintext_len = frames.len().max(1);
    loop {
        let length_value = u64::try_from(QUIC_PN_LEN + plaintext_len + QUIC_TAG_LEN).ok()?;
        let total = QUIC_HEADER_LEN
            .checked_add(varint_len(length_value))?
            .checked_add(QUIC_PN_LEN)?
            .checked_add(plaintext_len)?
            .checked_add(QUIC_TAG_LEN)?;
        if total >= QUIC_INITIAL_MIN_DATAGRAM_LEN {
            break;
        }
        plaintext_len = plaintext_len.checked_add(QUIC_INITIAL_MIN_DATAGRAM_LEN - total)?;
    }

    let mut plaintext = frames;
    plaintext.resize(plaintext_len, 0);
    let length_value = u64::try_from(QUIC_PN_LEN + plaintext_len + QUIC_TAG_LEN).ok()?;

    let mut packet = Vec::with_capacity(plaintext_len + QUIC_HEADER_LEN + varint_len(length_value));
    packet.push(0xc0 | (u8::try_from(QUIC_PN_LEN).ok()? - 1));
    packet.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).ok()?);
    packet.extend_from_slice(dcid);
    packet.push(0); // source connection ID length
    packet.push(0); // token length
    write_varint(length_value, &mut packet)?;
    let pn_offset = packet.len();
    packet.extend_from_slice(&[0u8; QUIC_PN_LEN]);

    let keys = quic_v1_client_initial_keys(dcid);
    let nonce = quic_nonce(&keys.iv, 0);
    let sealed = aes128_gcm_seal(&keys.key, &nonce, &packet, &plaintext);
    packet.extend_from_slice(&sealed);

    let sample: [u8; 16] = packet.get(pn_offset + 4..pn_offset + 20)?.try_into().ok()?;
    let mask = aes128_header_protection_mask(&keys.hp, &sample);
    packet[0] ^= mask[0] & 0x0f;
    for index in 0..QUIC_PN_LEN {
        packet[pn_offset + index] ^= mask[1 + index];
    }
    Some(packet)
}

/// Wraps a QUIC datagram in IPv4/UDP with correct checksums and the given TTL.
pub(crate) fn wrap_udp(
    packet: &PacketView<'_>,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
    datagram: &[u8],
) -> Option<Vec<u8>> {
    wrap_udp_with_id(packet, src_port, dst_port, ttl, datagram, None)
}

/// As [`wrap_udp`], with an optional IPv4 Identification override.
///
/// The voice decoy must carry the same Identification as the datagram it
/// precedes: that is what zapret sends and what the on-path filter correlates.
pub(crate) fn wrap_udp_with_id(
    packet: &PacketView<'_>,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
    datagram: &[u8],
    id: Option<u16>,
) -> Option<Vec<u8>> {
    let ipv4 = packet.ipv4()?;
    let udp_len = UDP_MIN_HEADER_LEN.checked_add(datagram.len())?;
    let udp_len_field = u16::try_from(udp_len).ok()?;
    let total_len = 20usize.checked_add(udp_len)?;
    let total_len_field = u16::try_from(total_len).ok()?;

    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&total_len_field.to_be_bytes());
    let identification = id.unwrap_or_else(|| identification(datagram));
    bytes[4..6].copy_from_slice(&identification.to_be_bytes());
    bytes[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    bytes[8] = ttl;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&ipv4.src.octets());
    bytes[16..20].copy_from_slice(&ipv4.dst.octets());
    let header_checksum = checksum16(&bytes[..20]);
    bytes[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    bytes[20..22].copy_from_slice(&src_port.to_be_bytes());
    bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
    bytes[24..26].copy_from_slice(&udp_len_field.to_be_bytes());
    bytes[28..].copy_from_slice(datagram);

    let checksum = udp_checksum(
        ipv4.src.octets(),
        ipv4.dst.octets(),
        udp_len_field,
        &bytes[20..],
    );
    bytes[26..28].copy_from_slice(&checksum.to_be_bytes());
    Some(bytes)
}

/// Computes the IPv4/UDP checksum without allocating a pseudo-header buffer.
///
/// The UDP checksum field inside `udp_segment_zeroed` must already be zero.
/// A zero result is encoded as `0xFFFF`, which verifies identically in RFC 768
/// and avoids the "not computed" encoding.
fn udp_checksum(src: [u8; 4], dst: [u8; 4], udp_len: u16, udp_segment_zeroed: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());

    let mut acc = u32::from(sum16(&pseudo)) + u32::from(sum16(udp_segment_zeroed));
    while acc > u32::from(u16::MAX) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let checksum = !(acc as u16);
    if checksum == 0 {
        u16::MAX
    } else {
        checksum
    }
}

/// Builds the decoy TLS ClientHello handshake message with a server_name
/// extension.
///
/// QUIC CRYPTO frames carry handshake messages directly, without the TLS
/// record header (RFC 9001, section 4.1.1), so the returned bytes start with
/// the handshake type and its three-byte length.
fn build_client_hello(sni: &DomainName, random: [u8; CLIENT_RANDOM_LEN]) -> Option<Vec<u8>> {
    let name = sni.as_str().as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(0); // empty session id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let list_len = 1usize.checked_add(2)?.checked_add(name.len())?;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&u16::try_from(2 + list_len).ok()?.to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(list_len).ok()?.to_be_bytes());
    extensions.push(0); // host_name
    extensions.extend_from_slice(&u16::try_from(name.len()).ok()?.to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&u16::try_from(extensions.len()).ok()?.to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).ok()?;
    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    Some(handshake)
}

/// Derives a deterministic destination connection ID from the captured packet.
///
/// The hash keeps different flows on different keys while making one capture
/// replay to identical bytes, which is what the deterministic tests expect.
fn connection_id(packet: &PacketView<'_>) -> [u8; QUIC_DCID_LEN] {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in packet.bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut cid = hash.to_be_bytes();
    if cid == [0u8; QUIC_DCID_LEN] {
        cid[QUIC_DCID_LEN - 1] = 1;
    }
    cid
}

/// Derives the decoy client random from the connection ID and decoy host.
fn seed(dcid: &[u8; QUIC_DCID_LEN], sni: &DomainName) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in dcid.iter().chain(sni.as_str().as_bytes()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if hash == 0 {
        hash = 0x9e37_79b9_7f4a_7c15;
    }
    hash
}

/// Derives an IPv4 identification value from the datagram.
fn identification(datagram: &[u8]) -> u16 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in datagram {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let value = u16::try_from(hash & 0xffff).unwrap_or(0);
    if value == 0 {
        1
    } else {
        value
    }
}

/// Encodes one QUIC variable-length integer.
fn write_varint(value: u64, out: &mut Vec<u8>) -> Option<()> {
    if value < 1 << 6 {
        out.push(u8::try_from(value).ok()?);
    } else if value < 1 << 14 {
        out.extend_from_slice(&(0x4000u16 | u16::try_from(value).ok()?).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&(0x8000_0000u32 | u32::try_from(value).ok()?).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes());
    }
    Some(())
}

/// Returns the encoded width of a QUIC variable-length integer.
fn varint_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

#[cfg(test)]
mod tests {
    use adpi_packet::checksum16;

    use super::udp_checksum;

    #[test]
    fn streaming_udp_checksum_matches_contiguous_pseudo_header() {
        let src = [192, 0, 2, 10];
        let dst = [198, 51, 100, 20];
        for payload_len in [0usize, 1, 7, 8, 1200, 1201] {
            let udp_len = 8 + payload_len;
            let mut segment = vec![0u8; udp_len];
            segment[0..2].copy_from_slice(&51_515u16.to_be_bytes());
            segment[2..4].copy_from_slice(&443u16.to_be_bytes());
            segment[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            for (index, byte) in segment[8..].iter_mut().enumerate() {
                *byte = ((index * 37 + 13) & 0xff) as u8;
            }

            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&src);
            pseudo.extend_from_slice(&dst);
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&segment);
            let expected = checksum16(&pseudo);

            assert_eq!(
                udp_checksum(src, dst, udp_len as u16, &segment),
                expected,
                "payload_len {payload_len}"
            );
        }
    }
}
