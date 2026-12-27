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

/// TCP option kind for the maximum segment size (RFC 9293).
pub const TCP_OPTION_MSS: u8 = 2;

/// TCP option kind for timestamps (RFC 7323).
pub const TCP_OPTION_TIMESTAMP: u8 = 8;

/// TCP option kind «end of option list».
const TCP_OPTION_EOL: u8 = 0;

/// TCP option kind «no operation», also used as padding.
const TCP_OPTION_NOP: u8 = 1;

/// Length in bytes of a TCP Timestamp option (kind, length, TSval, TSecr).
const TCP_OPTION_TIMESTAMP_LEN: usize = 10;

/// Decoded TCP Timestamp option (RFC 7323).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpTimestamp {
    /// Timestamp value (`TSval`).
    pub ts_val: u32,
    /// Timestamp echo reply (`TSecr`).
    pub ts_ecr: u32,
}

/// Reads the first TCP Timestamp option (kind 8, length 10) from a raw TCP option area.
///
/// NOP bytes and padding are skipped and EOL ends the list. Any malformed option
/// length (below 2, not 10 for Timestamp, or past the end of the area) invalidates
/// the area and returns `None`.
#[must_use]
pub fn tcp_timestamp_option(options: &[u8]) -> Option<TcpTimestamp> {
    let mut offset = 0_usize;
    let mut timestamp = None;
    while offset < options.len() {
        match options[offset] {
            TCP_OPTION_EOL => return timestamp,
            TCP_OPTION_NOP => offset += 1,
            TCP_OPTION_TIMESTAMP => {
                let length = usize::from(*options.get(offset + 1)?);
                let end = offset.checked_add(TCP_OPTION_TIMESTAMP_LEN)?;
                if length != TCP_OPTION_TIMESTAMP_LEN || end > options.len() {
                    return None;
                }
                if timestamp.is_none() {
                    timestamp = Some(TcpTimestamp {
                        ts_val: u32::from_be_bytes([
                            options[offset + 2],
                            options[offset + 3],
                            options[offset + 4],
                            options[offset + 5],
                        ]),
                        ts_ecr: u32::from_be_bytes([
                            options[offset + 6],
                            options[offset + 7],
                            options[offset + 8],
                            options[offset + 9],
                        ]),
                    });
                }
                offset = end;
            }
            _ => {
                let length = usize::from(*options.get(offset + 1)?);
                let end = offset.checked_add(length)?;
                if length < 2 || end > options.len() {
                    return None;
                }
                offset = end;
            }
        }
    }
    timestamp
}

/// Rewrites the first TCP Timestamp option's `TSval` by `ts_val_delta` using
/// wrapping signed addition (`ts_val.wrapping_add_signed(ts_val_delta)`).
///
/// All other options and `TSecr` are preserved byte-for-byte. Returns `None`
/// when no Timestamp option is present or the option area is malformed.
#[must_use]
pub fn rewrite_tcp_timestamp(options: &[u8], ts_val_delta: i32) -> Option<Vec<u8>> {
    let mut offset = 0_usize;
    let mut ts_offset = None;
    while offset < options.len() {
        match options[offset] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => offset += 1,
            TCP_OPTION_TIMESTAMP => {
                let length = usize::from(*options.get(offset + 1)?);
                let end = offset.checked_add(TCP_OPTION_TIMESTAMP_LEN)?;
                if length != TCP_OPTION_TIMESTAMP_LEN || end > options.len() {
                    return None;
                }
                if ts_offset.is_none() {
                    ts_offset = Some(offset);
                }
                offset = end;
            }
            _ => {
                let length = usize::from(*options.get(offset + 1)?);
                let end = offset.checked_add(length)?;
                if length < 2 || end > options.len() {
                    return None;
                }
                offset = end;
            }
        }
    }
    let start = ts_offset?;
    let ts_val = u32::from_be_bytes([
        options[start + 2],
        options[start + 3],
        options[start + 4],
        options[start + 5],
    ]);
    let mut rewritten = options.to_vec();
    rewritten[start + 2..start + 6]
        .copy_from_slice(&ts_val.wrapping_add_signed(ts_val_delta).to_be_bytes());
    Some(rewritten)
}

/// Reads the MSS option (kind 2, length 4) from a raw TCP option area.
///
/// NOP bytes and padding are skipped and EOL ends the list. A malformed length
/// (below 2, not 4 for MSS, or past the end of the area) makes the whole area
/// untrusted and returns None instead of guessing; the caller then keeps the
/// default MSS. The function never panics and never indexes out of bounds.
#[must_use]
pub fn mss_option(options: &[u8]) -> Option<u16> {
    let mut offset = 0_usize;
    let mut mss = None;
    while offset < options.len() {
        match options[offset] {
            TCP_OPTION_EOL => return mss,
            TCP_OPTION_NOP => offset += 1,
            TCP_OPTION_MSS => {
                let length = *options.get(offset + 1)?;
                let end = offset.checked_add(4)?;
                if length != 4 || end > options.len() {
                    return None;
                }
                if mss.is_none() {
                    mss = Some(u16::from_be_bytes([
                        options[offset + 2],
                        options[offset + 3],
                    ]));
                }
                offset = end;
            }
            _ => {
                let length = usize::from(*options.get(offset + 1)?);
                let end = offset.checked_add(length)?;
                if length < 2 || end > options.len() {
                    return None;
                }
                offset = end;
            }
        }
    }
    mss
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_well_formed_mss_option_is_read() {
        assert_eq!(mss_option(&[2, 4, 0x05, 0xb4]), Some(1460));
        assert_eq!(mss_option(&[2, 4, 0x00, 0x64]), Some(100));
    }

    #[test]
    fn nop_padding_and_eol_are_handled() {
        assert_eq!(mss_option(&[1, 1, 2, 4, 0x05, 0xb4, 1, 1]), Some(1460));
        assert_eq!(mss_option(&[1, 2, 4, 0x05, 0xb4]), Some(1460));
        assert_eq!(mss_option(&[0, 0, 0, 0]), None, "EOL before any MSS");
        assert_eq!(mss_option(&[1, 1, 1, 0]), None, "padding only");
    }

    #[test]
    fn a_missing_option_returns_none() {
        assert_eq!(mss_option(&[]), None);
        assert_eq!(mss_option(&[4, 2]), None, "another option kind");
    }

    #[test]
    fn a_malformed_option_area_returns_none() {
        assert_eq!(mss_option(&[2]), None, "truncated option header");
        assert_eq!(mss_option(&[2, 3, 0, 0]), None, "MSS length is not 4");
        assert_eq!(mss_option(&[2, 4, 0x05]), None, "truncated MSS value");
        assert_eq!(mss_option(&[2, 0]), None, "zero length");
        assert_eq!(mss_option(&[4, 9, 0, 0, 0]), None, "option past the area");
        assert_eq!(
            mss_option(&[2, 4, 0x05, 0xb4, 4, 1]),
            None,
            "a malformed option after a valid MSS invalidates the area"
        );
    }
}
