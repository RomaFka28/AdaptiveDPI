//! UDP datagram parsing.
//!
//! The MVP never mutates UDP traffic. Parsing it is enough to recognise and
//! exclude it, and to prove in tests that exclusion leaves packets untouched.
//! The opt-in QUIC branch only reads the payload and never rewrites the captured
//! datagram in place; with `fragment_bytes` the pipeline sends two IPv4
//! fragments instead of the original.

use crate::checksum::{checksum16, ipv4_udp_checksum};
use crate::ip::{parse_ipv4, IPPROTO_UDP, IPV4_MIN_HEADER_LEN};
use crate::view::ParseError;

/// Size in bytes of a UDP header.
pub const UDP_MIN_HEADER_LEN: usize = 8;

/// Smallest accepted UDP padding increment in bytes.
pub const UDP_PADDING_MIN: usize = 2;

/// Largest accepted UDP padding increment in bytes.
pub const UDP_PADDING_MAX: usize = 64;

/// Default IPv4 path MTU used when checking padded UDP datagram size.
pub const DEFAULT_IPV4_MTU: usize = 1_500;

/// Offset of the IPv4 checksum field inside the header.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// Offset of the UDP checksum field inside the UDP header.
const UDP_CHECKSUM_OFFSET: usize = 6;

/// Decoded UDP header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Datagram length in bytes, header included, as declared in the header.
    pub len: u16,
}

/// Parsed UDP datagram borrowing from the captured packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    /// Decoded header fields.
    pub header: UdpHeader,
    /// Bytes after the UDP header, bounded by the declared datagram length.
    pub payload: &'a [u8],
}

/// Parses a UDP datagram whose first byte is the UDP source port.
pub(crate) fn parse_udp(datagram: &[u8]) -> Result<UdpDatagram<'_>, ParseError> {
    if datagram.len() < UDP_MIN_HEADER_LEN {
        return Err(ParseError::Truncated);
    }

    let len = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));
    if len < UDP_MIN_HEADER_LEN {
        return Err(ParseError::Malformed);
    }
    if datagram.len() < len {
        return Err(ParseError::Truncated);
    }

    Ok(UdpDatagram {
        header: UdpHeader {
            src_port: u16::from_be_bytes([datagram[0], datagram[1]]),
            dst_port: u16::from_be_bytes([datagram[2], datagram[3]]),
            len: len as u16,
        },
        payload: &datagram[UDP_MIN_HEADER_LEN..len],
    })
}

/// Appends `increment` zero bytes to an unfragmented IPv4/UDP datagram and
/// updates IPv4/UDP lengths and checksums.
///
/// Returns `None` when `increment` is outside `2..=64`, the packet is not an
/// unfragmented IPv4/UDP datagram without IPv4 options, the UDP length field
/// disagrees with the IPv4 payload length, or `packet.len() + increment > max_mtu`.
#[must_use]
pub fn pad_udp_datagram(packet: &[u8], increment: usize, max_mtu: usize) -> Option<Vec<u8>> {
    if !(UDP_PADDING_MIN..=UDP_PADDING_MAX).contains(&increment) {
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
    if packet.len().checked_add(increment)? > max_mtu {
        return None;
    }
    let total_len = usize::from(header.total_len);
    let new_total_len = total_len.checked_add(increment)?;
    let new_total_field = u16::try_from(new_total_len).ok()?;
    let new_udp_len = transport.len().checked_add(increment)?;
    let new_udp_field = u16::try_from(new_udp_len).ok()?;

    let mut padded = Vec::with_capacity(new_total_len);
    padded.extend_from_slice(packet.get(..total_len)?);
    padded.resize(new_total_len, 0);
    padded[2..4].copy_from_slice(&new_total_field.to_be_bytes());
    padded[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&[0, 0]);
    let ip_checksum = checksum16(&padded[..IPV4_MIN_HEADER_LEN]);
    padded[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&ip_checksum.to_be_bytes());

    padded[IPV4_MIN_HEADER_LEN + 4..IPV4_MIN_HEADER_LEN + 6]
        .copy_from_slice(&new_udp_field.to_be_bytes());
    let udp_checksum =
        ipv4_udp_checksum(header.src, header.dst, &padded[IPV4_MIN_HEADER_LEN..]).ok()?;
    padded
        [IPV4_MIN_HEADER_LEN + UDP_CHECKSUM_OFFSET..IPV4_MIN_HEADER_LEN + UDP_CHECKSUM_OFFSET + 2]
        .copy_from_slice(&udp_checksum.to_be_bytes());
    Some(padded)
}
