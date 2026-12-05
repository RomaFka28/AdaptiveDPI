//! UDP datagram parsing.
//!
//! The MVP never mutates UDP traffic. Parsing it is enough to recognise and
//! exclude it, and to prove in tests that exclusion leaves packets untouched.
//! The opt-in QUIC branch only reads the payload and never rewrites the captured
//! datagram in place; with `fragment_bytes` the pipeline sends two IPv4
//! fragments instead of the original.

use crate::view::ParseError;

/// Size in bytes of a UDP header.
pub const UDP_MIN_HEADER_LEN: usize = 8;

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
