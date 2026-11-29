//! TCP header parsing.

use crate::view::ParseError;

/// Size in bytes of a TCP header without options.
pub const TCP_MIN_HEADER_LEN: usize = 20;

/// FIN flag: the sender has no more data to send.
pub const TCP_FLAG_FIN: u8 = 0x01;
/// SYN flag: sequence numbers are being synchronised.
pub const TCP_FLAG_SYN: u8 = 0x02;
/// RST flag: the connection is being reset.
pub const TCP_FLAG_RST: u8 = 0x04;
/// PSH flag: the receiver should pass the data on immediately.
pub const TCP_FLAG_PSH: u8 = 0x08;
/// ACK flag: the acknowledgement field is meaningful.
pub const TCP_FLAG_ACK: u8 = 0x10;
/// URG flag: the urgent pointer field is meaningful.
pub const TCP_FLAG_URG: u8 = 0x20;

/// Decoded TCP header fields the packet pipeline needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgement number.
    pub ack: u32,
    /// Header length in bytes, options included.
    pub header_len: u8,
    /// Raw flags byte, including the ECN bits.
    pub flags: u8,
}

impl TcpHeader {
    /// Returns true when the FIN flag is set.
    #[must_use]
    pub const fn is_fin(&self) -> bool {
        self.flags & TCP_FLAG_FIN != 0
    }

    /// Returns true when the SYN flag is set.
    #[must_use]
    pub const fn is_syn(&self) -> bool {
        self.flags & TCP_FLAG_SYN != 0
    }

    /// Returns true when the RST flag is set.
    #[must_use]
    pub const fn is_rst(&self) -> bool {
        self.flags & TCP_FLAG_RST != 0
    }

    /// Returns true when the PSH flag is set.
    #[must_use]
    pub const fn is_psh(&self) -> bool {
        self.flags & TCP_FLAG_PSH != 0
    }

    /// Returns true when the ACK flag is set.
    #[must_use]
    pub const fn is_ack(&self) -> bool {
        self.flags & TCP_FLAG_ACK != 0
    }

    /// Returns true when the URG flag is set.
    #[must_use]
    pub const fn is_urg(&self) -> bool {
        self.flags & TCP_FLAG_URG != 0
    }
}

/// Parsed TCP segment borrowing from the captured packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    /// Decoded header fields.
    pub header: TcpHeader,
    /// Bytes after the TCP header, bounded by the IP total length.
    pub payload: &'a [u8],
}

/// Parses a TCP segment whose first byte is the TCP source port.
pub(crate) fn parse_tcp(segment: &[u8]) -> Result<TcpSegment<'_>, ParseError> {
    if segment.len() < TCP_MIN_HEADER_LEN {
        return Err(ParseError::Truncated);
    }

    let header_len = usize::from(segment[12] >> 4) * 4;
    if header_len < TCP_MIN_HEADER_LEN {
        return Err(ParseError::Malformed);
    }
    if segment.len() < header_len {
        return Err(ParseError::Truncated);
    }

    Ok(TcpSegment {
        header: TcpHeader {
            src_port: u16::from_be_bytes([segment[0], segment[1]]),
            dst_port: u16::from_be_bytes([segment[2], segment[3]]),
            seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
            ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
            header_len: header_len as u8,
            flags: segment[13],
        },
        payload: &segment[header_len..],
    })
}
