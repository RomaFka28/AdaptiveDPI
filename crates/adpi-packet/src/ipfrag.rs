//! Splitting one IPv4/UDP datagram into two IPv4 fragments.
//!
//! A stateless DPI analyses every packet on its own and never reassembles IPv4
//! fragments, so an outbound QUIC Initial can be hidden by sending it as two
//! fragments. The split keeps the IPv4 and UDP headers in the first fragment,
//! which still exposes the ports, and computes the full UDP checksum over the
//! original datagram because it covers the whole reassembled datagram.
//!
//! The UDP checksum is recomputed rather than copied: WinDivert and the NIC do
//! not finalize checksums for packets with the more-fragments flag or a
//! non-zero fragment offset, and NDIS TX checksum offload can leave a partial
//! pseudo-header checksum in the captured UDP header. Computing the full
//! checksum over the original datagram ensures the peer validates the
//! reassembled UDP datagram cleanly.
//!
//! Every rejection returns `None`; the caller then forwards the original
//! datagram unchanged.

use crate::checksum::{checksum16, ipv4_udp_checksum, tcp_checksum};
use crate::ip::{parse_ipv4, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN};
use crate::tcp::parse_tcp;
use crate::udp::{parse_udp, UDP_MIN_HEADER_LEN};

/// Smallest accepted split position, in bytes of the UDP payload.
pub const IPV4_FRAGMENT_MIN_BYTES: usize = 8;

/// Smallest accepted split position, in bytes of the TCP segment (including the 20-byte header).
pub const IPV4_TCP_FRAGMENT_MIN_BYTES: usize = 24;

/// Largest accepted split position, in bytes of the UDP payload.
///
/// The bound keeps the first fragment far below the IPv4 length limit and
/// matches the range configuration validation accepts.
pub const IPV4_FRAGMENT_MAX_BYTES: usize = 1_400;

/// Flag bit of the IPv4 flags/fragment field that marks more fragments.
const FLAG_MORE_FRAGMENTS: u16 = 0x2000;

/// Mask of the fragment offset field, counted in eight-byte units.
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// Size of one fragment offset unit: a non-last fragment payload is a multiple
/// of it.
const FRAGMENT_UNIT_BYTES: usize = 8;

/// Offset of the IPv4 checksum field inside the header.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// FNV-1a offset basis for the identification fallback.
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// FNV-1a prime for the identification fallback.
const FNV_PRIME: u32 = 0x0100_0193;

/// Two fragments that replace one IPv4 datagram on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4FragmentPair {
    /// First fragment: IPv4 header, transport header and the first payload bytes.
    pub first: Vec<u8>,
    /// Second fragment: IPv4 header and the remaining payload bytes.
    pub second: Vec<u8>,
}

impl Ipv4FragmentPair {
    /// Returns the two fragments in wire order (`[second, first]` when `disorder` is true).
    #[must_use]
    pub fn into_packets(self, disorder: bool) -> [Vec<u8>; 2] {
        if disorder {
            [self.second, self.first]
        } else {
            [self.first, self.second]
        }
    }
}

/// Returns true when `fragment_bytes` is an accepted UDP-payload split.
#[must_use]
pub const fn valid_fragment_bytes(fragment_bytes: usize) -> bool {
    fragment_bytes >= IPV4_FRAGMENT_MIN_BYTES
        && fragment_bytes <= IPV4_FRAGMENT_MAX_BYTES
        && fragment_bytes.is_multiple_of(FRAGMENT_UNIT_BYTES)
}

/// Returns true when `pos_tcp` is an accepted IPv4/TCP fragment split offset in bytes.
#[must_use]
pub const fn valid_tcp_fragment_bytes(pos_tcp: usize) -> bool {
    pos_tcp >= IPV4_TCP_FRAGMENT_MIN_BYTES
        && pos_tcp <= IPV4_FRAGMENT_MAX_BYTES
        && pos_tcp.is_multiple_of(FRAGMENT_UNIT_BYTES)
}

/// Splits one unfragmented IPv4/TCP segment into two IPv4 fragments at byte offset `pos_tcp`.
///
/// Computes the full TCP checksum over the original segment before splitting, clears DF,
/// sets MF=1/offset=0 on the first fragment and MF=0/offset=`pos_tcp / 8` on the second,
/// shares a non-zero IPv4 identification, and recomputes both IPv4 header checksums.
///
/// Returns `None` on invalid `pos_tcp`, IPv4 options, already fragmented packets,
/// non-TCP packets, malformed TCP headers, or when `pos_tcp >= transport.len()`.
///
/// Note: per RFC 1858, splitting a TCP header containing options with
/// `pos_tcp < 32` can trigger stateless firewall drops on fragments that split
/// the TCP header/options boundary; prefer `pos_tcp >= 32` when TCP options may
/// be present.
#[must_use]
pub fn fragment_tcp_segment(packet: &[u8], pos_tcp: usize) -> Option<Ipv4FragmentPair> {
    if !valid_tcp_fragment_bytes(pos_tcp) {
        return None;
    }
    let (header, transport) = parse_ipv4(packet).ok()?;
    if header.protocol != IPPROTO_TCP || usize::from(header.header_len) != IPV4_MIN_HEADER_LEN {
        return None;
    }
    parse_tcp(transport).ok()?;
    if pos_tcp >= transport.len() {
        return None;
    }

    let identification = fragment_identification(packet, header.identification);
    let full_tcp_checksum = tcp_checksum(packet).ok()?;
    let first_len = IPV4_MIN_HEADER_LEN + pos_tcp;
    let second_len = IPV4_MIN_HEADER_LEN + (transport.len() - pos_tcp);
    let first_total = u16::try_from(first_len).ok()?;
    let second_total = u16::try_from(second_len).ok()?;
    let second_offset = u16::try_from(pos_tcp / FRAGMENT_UNIT_BYTES).ok()?;
    if second_offset > FRAGMENT_OFFSET_MASK {
        return None;
    }
    let base = packet.get(..IPV4_MIN_HEADER_LEN)?;

    let mut first = Vec::with_capacity(first_len);
    first.extend_from_slice(base);
    first[2..4].copy_from_slice(&first_total.to_be_bytes());
    first[4..6].copy_from_slice(&identification.to_be_bytes());
    first[6..8].copy_from_slice(&FLAG_MORE_FRAGMENTS.to_be_bytes());
    first[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&[0, 0]);
    first.extend_from_slice(&transport[..pos_tcp]);
    // pos_tcp >= IPV4_TCP_FRAGMENT_MIN_BYTES (24), so TCP checksum field (16..18) is in first.
    first[IPV4_MIN_HEADER_LEN + 16..IPV4_MIN_HEADER_LEN + 18]
        .copy_from_slice(&full_tcp_checksum.to_be_bytes());
    let first_checksum = checksum16(&first[..IPV4_MIN_HEADER_LEN]);
    first[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&first_checksum.to_be_bytes());

    let mut second = Vec::with_capacity(second_len);
    second.extend_from_slice(base);
    second[2..4].copy_from_slice(&second_total.to_be_bytes());
    second[4..6].copy_from_slice(&identification.to_be_bytes());
    second[6..8].copy_from_slice(&second_offset.to_be_bytes());
    second[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&[0, 0]);
    second.extend_from_slice(&transport[pos_tcp..]);
    let second_checksum = checksum16(&second[..IPV4_MIN_HEADER_LEN]);
    second[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&second_checksum.to_be_bytes());

    Some(Ipv4FragmentPair { first, second })
}

/// Splits one IPv4/UDP datagram into two IPv4 fragments.
///
/// The split point is `fragment_bytes` bytes into the UDP payload. The first
/// fragment carries the IPv4 header, the UDP header and those bytes, with the
/// more-fragments flag set and offset zero. The second carries the remaining
/// payload with the more-fragments flag clear and offset
/// `(UDP header + fragment_bytes) / 8`, so reassembly at the peer reproduces
/// the original datagram byte for byte.
///
/// Both fragments keep the captured TTL and protocol, use the same
/// identification (the captured value, or a hash of the datagram when the
/// capture carried zero, so the field is never zero and two Initials to one
/// server cannot share it), clear the don't-fragment flag and recompute the
/// IPv4 header checksum. The full UDP checksum is computed from the original
/// datagram (covering the pseudo-header, UDP header with checksum zeroed, and
/// complete payload), replacing any partial NDIS offload checksum.
///
/// Returns `None` when the position is outside `8..=1400` or not a multiple of
/// eight, when it is at or beyond the payload, when the packet is not an
/// unfragmented IPv4/UDP datagram, when the IPv4 header carries options, or
/// when the UDP length field does not match the IPv4 payload.
#[must_use]
pub fn fragment_udp_datagram(packet: &[u8], fragment_bytes: usize) -> Option<Ipv4FragmentPair> {
    if !valid_fragment_bytes(fragment_bytes) {
        return None;
    }
    let (header, transport) = parse_ipv4(packet).ok()?;
    if header.protocol != IPPROTO_UDP || usize::from(header.header_len) != IPV4_MIN_HEADER_LEN {
        return None;
    }
    let udp = parse_udp(transport).ok()?;
    if usize::from(udp.header.len) != transport.len() {
        return None;
    }
    let payload = udp.payload;
    if fragment_bytes >= payload.len() {
        return None;
    }

    let identification = fragment_identification(packet, header.identification);
    let udp_checksum = ipv4_udp_checksum(header.src, header.dst, transport).ok()?;
    let first_len = IPV4_MIN_HEADER_LEN + UDP_MIN_HEADER_LEN + fragment_bytes;
    let second_len = IPV4_MIN_HEADER_LEN + payload.len() - fragment_bytes;
    let first_total = u16::try_from(first_len).ok()?;
    let second_total = u16::try_from(second_len).ok()?;
    let second_offset =
        u16::try_from((UDP_MIN_HEADER_LEN + fragment_bytes) / FRAGMENT_UNIT_BYTES).ok()?;
    if second_offset > FRAGMENT_OFFSET_MASK {
        return None;
    }
    let base = packet.get(..IPV4_MIN_HEADER_LEN)?;

    let mut first = Vec::with_capacity(first_len);
    first.extend_from_slice(base);
    first[2..4].copy_from_slice(&first_total.to_be_bytes());
    first[4..6].copy_from_slice(&identification.to_be_bytes());
    first[6..8].copy_from_slice(&FLAG_MORE_FRAGMENTS.to_be_bytes());
    first[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&[0, 0]);
    first.extend_from_slice(&transport[..UDP_MIN_HEADER_LEN]);
    first[IPV4_MIN_HEADER_LEN + 6..IPV4_MIN_HEADER_LEN + 8]
        .copy_from_slice(&udp_checksum.to_be_bytes());
    first.extend_from_slice(&payload[..fragment_bytes]);
    let first_checksum = checksum16(&first[..IPV4_MIN_HEADER_LEN]);
    first[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&first_checksum.to_be_bytes());

    let mut second = Vec::with_capacity(second_len);
    second.extend_from_slice(base);
    second[2..4].copy_from_slice(&second_total.to_be_bytes());
    second[4..6].copy_from_slice(&identification.to_be_bytes());
    second[6..8].copy_from_slice(&second_offset.to_be_bytes());
    second[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&[0, 0]);
    second.extend_from_slice(&payload[fragment_bytes..]);
    let second_checksum = checksum16(&second[..IPV4_MIN_HEADER_LEN]);
    second[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&second_checksum.to_be_bytes());

    Some(Ipv4FragmentPair { first, second })
}

/// Returns the identification both fragments share.
///
/// The captured value is kept when it is already non-zero. A zero field (some
/// stacks use it for every don't-fragment datagram) is replaced by a hash of
/// the datagram so two Initials to the same server do not collide in the
/// receiver's reassembly table, which is keyed by addresses, protocol and
/// identification.
fn fragment_identification(packet: &[u8], captured: u16) -> u16 {
    if captured != 0 {
        return captured;
    }
    let mut hash = FNV_OFFSET_BASIS;
    for byte in packet {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    let value = (hash ^ (hash >> 16)) as u16;
    if value == 0 {
        1
    } else {
        value
    }
}
