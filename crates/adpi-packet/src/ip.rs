//! IPv4 header parsing shared by the packet view and the checksum code.

use std::net::Ipv4Addr;

use crate::view::ParseError;

/// Size in bytes of an IPv4 header without options.
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// IANA protocol number of TCP.
pub const IPPROTO_TCP: u8 = 6;

/// IANA protocol number of UDP.
pub const IPPROTO_UDP: u8 = 17;

/// Flag bit that marks a packet as one of a fragmented datagram.
const FLAG_MORE_FRAGMENTS: u16 = 0x2000;

/// Mask of the fragment offset field.
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// Decoded IPv4 header fields the packet pipeline needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Header length in bytes, including options.
    pub header_len: u8,
    /// Total packet length in bytes, header included, as declared in the header.
    pub total_len: u16,
    /// Time to live.
    pub ttl: u8,
    /// IANA protocol number of the payload.
    pub protocol: u8,
    /// Identification field.
    pub identification: u16,
    /// Raw flags and fragment offset field.
    pub flags_fragment: u16,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
}

/// Parses an IPv4 header and returns it with the transport-layer bytes.
///
/// The returned slice ends at the declared total length, so capture padding
/// after the packet is never handed out as transport payload.
///
/// Checksums are not validated: captured packets can carry checksum values
/// that hardware offload never completed, and a stale checksum is not a reason
/// to drop traffic. Repair is done with the functions in the checksum module
/// before reinjection.
pub(crate) fn parse_ipv4(bytes: &[u8]) -> Result<(Ipv4Header, &[u8]), ParseError> {
    if bytes.len() < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    if bytes[0] >> 4 != 4 {
        return Err(ParseError::Unsupported);
    }

    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    if header_len < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Malformed);
    }
    if bytes.len() < header_len {
        return Err(ParseError::Truncated);
    }

    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len {
        return Err(ParseError::Malformed);
    }
    if bytes.len() < total_len {
        return Err(ParseError::Truncated);
    }

    let flags_fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if flags_fragment & FLAG_MORE_FRAGMENTS != 0 || flags_fragment & FRAGMENT_OFFSET_MASK != 0 {
        return Err(ParseError::Unsupported);
    }

    let header = Ipv4Header {
        header_len: header_len as u8,
        total_len: total_len as u16,
        ttl: bytes[8],
        protocol: bytes[9],
        identification: u16::from_be_bytes([bytes[4], bytes[5]]),
        flags_fragment,
        src: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
        dst: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
    };

    Ok((header, &bytes[header_len..total_len]))
}
