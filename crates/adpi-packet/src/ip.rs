//! IPv4 and IPv6 header parsing shared by the packet view and the checksum code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::view::ParseError;

/// Size in bytes of an IPv4 header without options.
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// Size in bytes of the fixed IPv6 header.
pub const IPV6_HEADER_LEN: usize = 40;

/// IANA protocol number of IPv6 Hop-by-Hop Options.
pub const IPPROTO_HOPOPT: u8 = 0;

/// IANA protocol number of TCP.
pub const IPPROTO_TCP: u8 = 6;

/// IANA protocol number of UDP.
pub const IPPROTO_UDP: u8 = 17;

/// IANA protocol number of IPv6 Routing Header.
pub const IPPROTO_ROUTING: u8 = 43;

/// IANA protocol number of IPv6 Fragment Header.
pub const IPPROTO_FRAGMENT: u8 = 44;

/// IANA protocol number of IPsec ESP.
pub const IPPROTO_ESP: u8 = 50;

/// IANA protocol number of IPsec AH.
pub const IPPROTO_AH: u8 = 51;

/// IANA protocol number of IPv6 Destination Options.
pub const IPPROTO_DSTOPT: u8 = 60;

/// Upper bound on skipped IPv6 extension headers to prevent pathological chains.
const IPV6_MAX_EXT_HEADERS: usize = 8;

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

/// Decoded IPv6 header fields (including skipped fixed-layout extension headers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Traffic class field (8 bits).
    pub traffic_class: u8,
    /// Flow label field (20 bits).
    pub flow_label: u32,
    /// Payload length in bytes after the fixed 40-byte header, including extension headers.
    pub payload_len: u16,
    /// Upper-layer protocol number after skipping supported extension headers.
    pub next_header: u8,
    /// Hop limit (IPv6 equivalent of TTL).
    pub hop_limit: u8,
    /// Source address.
    pub src: Ipv6Addr,
    /// Destination address.
    pub dst: Ipv6Addr,
    /// Total header length in bytes (40 + skipped extension headers).
    pub header_len: usize,
}

/// Decoded IPv4 or IPv6 header with unified accessors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpHeader {
    /// An IPv4 header.
    V4(Ipv4Header),
    /// An IPv6 header.
    V6(Ipv6Header),
}

impl IpHeader {
    /// Returns true when the header is IPv6.
    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns the total IP header length in bytes (including IPv4 options or IPv6 extension headers).
    #[must_use]
    pub const fn header_len(&self) -> usize {
        match self {
            Self::V4(h) => h.header_len as usize,
            Self::V6(h) => h.header_len,
        }
    }

    /// Returns the declared total IP packet length in bytes (header included).
    #[must_use]
    pub const fn total_len(&self) -> usize {
        match self {
            Self::V4(h) => h.total_len as usize,
            Self::V6(h) => IPV6_HEADER_LEN + h.payload_len as usize,
        }
    }

    /// Returns the TTL (IPv4) or hop limit (IPv6).
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        match self {
            Self::V4(h) => h.ttl,
            Self::V6(h) => h.hop_limit,
        }
    }

    /// Returns the upper-layer IANA protocol number.
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        match self {
            Self::V4(h) => h.protocol,
            Self::V6(h) => h.next_header,
        }
    }

    /// Returns the source IP address.
    #[must_use]
    pub const fn src(&self) -> IpAddr {
        match self {
            Self::V4(h) => IpAddr::V4(h.src),
            Self::V6(h) => IpAddr::V6(h.src),
        }
    }

    /// Returns the destination IP address.
    #[must_use]
    pub const fn dst(&self) -> IpAddr {
        match self {
            Self::V4(h) => IpAddr::V4(h.dst),
            Self::V6(h) => IpAddr::V6(h.dst),
        }
    }

    /// Returns the inner IPv4 header when present.
    #[must_use]
    pub const fn ipv4(&self) -> Option<&Ipv4Header> {
        match self {
            Self::V4(h) => Some(h),
            Self::V6(_) => None,
        }
    }

    /// Returns the inner IPv6 header when present.
    #[must_use]
    pub const fn ipv6(&self) -> Option<&Ipv6Header> {
        match self {
            Self::V4(_) => None,
            Self::V6(h) => Some(h),
        }
    }
}

/// Parses an IPv6 header, skipping Hop-by-Hop (`0`), Routing (`43`), and
/// Destination Options (`60`) extension headers.
///
/// Fragment (`44`), ESP (`50`), AH (`51`), and any other next header besides
/// TCP (`6`) and UDP (`17`) are rejected with `ParseError::Unsupported`.
pub(crate) fn parse_ipv6(bytes: &[u8]) -> Result<(Ipv6Header, &[u8]), ParseError> {
    if bytes.len() < IPV6_HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    if bytes[0] >> 4 != 6 {
        return Err(ParseError::Unsupported);
    }

    let traffic_class = ((bytes[0] & 0x0f) << 4) | (bytes[1] >> 4);
    let flow_label =
        (u32::from(bytes[1] & 0x0f) << 16) | (u32::from(bytes[2]) << 8) | u32::from(bytes[3]);
    let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]);
    let mut next_header = bytes[6];
    let hop_limit = bytes[7];

    let total_len = IPV6_HEADER_LEN + usize::from(payload_len);
    if bytes.len() < total_len {
        return Err(ParseError::Truncated);
    }

    let src = Ipv6Addr::from([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let dst = Ipv6Addr::from([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]);

    let mut offset = IPV6_HEADER_LEN;
    let mut ext_count = 0usize;
    while matches!(
        next_header,
        IPPROTO_HOPOPT | IPPROTO_ROUTING | IPPROTO_DSTOPT
    ) {
        if ext_count >= IPV6_MAX_EXT_HEADERS {
            return Err(ParseError::Unsupported);
        }
        if offset.checked_add(8).is_none_or(|end| end > total_len) {
            return Err(ParseError::Malformed);
        }
        if next_header == IPPROTO_ROUTING && bytes[offset + 3] != 0 {
            return Err(ParseError::Unsupported);
        }
        let ext_next = bytes[offset];
        let ext_len = (usize::from(bytes[offset + 1]) + 1) * 8;
        let next_offset = offset.checked_add(ext_len).ok_or(ParseError::Malformed)?;
        if next_offset > total_len {
            return Err(ParseError::Malformed);
        }
        offset = next_offset;
        next_header = ext_next;
        ext_count += 1;
    }

    match next_header {
        IPPROTO_TCP | IPPROTO_UDP => {}
        IPPROTO_FRAGMENT | IPPROTO_ESP | IPPROTO_AH => return Err(ParseError::Unsupported),
        _ => return Err(ParseError::Unsupported),
    }

    let header = Ipv6Header {
        traffic_class,
        flow_label,
        payload_len,
        next_header,
        hop_limit,
        src,
        dst,
        header_len: offset,
    };

    Ok((header, &bytes[offset..total_len]))
}

/// Parses either an IPv4 or IPv6 header based on the IP version nibble.
pub(crate) fn parse_ip(bytes: &[u8]) -> Result<(IpHeader, &[u8]), ParseError> {
    if bytes.len() < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    match bytes[0] >> 4 {
        4 => parse_ipv4(bytes).map(|(h, s)| (IpHeader::V4(h), s)),
        6 => parse_ipv6(bytes).map(|(h, s)| (IpHeader::V6(h), s)),
        _ => Err(ParseError::Unsupported),
    }
}
