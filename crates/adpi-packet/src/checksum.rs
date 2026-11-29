//! Internet checksums (RFC 1071) and in-place repair for IPv4 TCP.
//!
//! A strategy that edits a header or payload invalidates the checksum, so the
//! bytes have to be repaired before reinjection. The mutating repair API
//! (`fix_ipv4_checksum` and `fix_tcp_checksum`) is IPv4 TCP only; the pure
//! checksum helpers such as `ipv4_header_checksum` stay protocol-agnostic.
//! The parser never rejects a packet because a captured checksum is stale:
//! hardware offload and capture order make the field unreliable, and dropping
//! the packet would break fail-open.

use std::net::Ipv4Addr;

use crate::ip::{parse_ipv4, IPPROTO_TCP};
use crate::tcp::parse_tcp;
use crate::view::ParseError;

/// Offset of the checksum field inside an IPv4 header.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// Offset of the checksum field inside a TCP header.
const TCP_CHECKSUM_OFFSET: usize = 16;

/// Returns the folded one's complement sum of `data` as defined by RFC 1071.
#[must_use]
pub fn sum16(data: &[u8]) -> u16 {
    fold(add_bytes(0, data))
}

/// Returns the Internet checksum of `data`.
///
/// A computed zero is encoded as `0xFFFF`. Both encodings verify the same way,
/// because a zero field also completes the sum to `0xFFFF`.
#[must_use]
pub fn checksum16(data: &[u8]) -> u16 {
    complement(sum16(data))
}

/// Returns the value the IPv4 header checksum field should hold.
///
/// The field itself is treated as zero, so the result is what to write after
/// the header was edited.
pub fn ipv4_header_checksum(packet: &[u8]) -> Result<u16, ParseError> {
    let (header, _) = parse_ipv4(packet)?;
    Ok(header_checksum(packet, usize::from(header.header_len)))
}

/// Rewrites the IPv4 header checksum in place.
///
/// Part of the mutating repair API, which is IPv4 TCP only: any other IPv4
/// protocol is refused with `ParseError::Unsupported` and left untouched.
pub fn fix_ipv4_checksum(packet: &mut [u8]) -> Result<(), ParseError> {
    let header_len = {
        let (header, _) = parse_ipv4(packet)?;
        if header.protocol != IPPROTO_TCP {
            return Err(ParseError::Unsupported);
        }
        usize::from(header.header_len)
    };

    let value = header_checksum(packet, header_len);
    packet[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Returns the value the TCP checksum field should hold.
///
/// The field itself is treated as zero. The checksum covers the TCP header,
/// the payload and the IPv4 pseudo header, so a TTL change alone leaves it
/// valid.
pub fn tcp_checksum(packet: &[u8]) -> Result<u16, ParseError> {
    let (header, segment) = parse_ipv4(packet)?;
    if header.protocol != IPPROTO_TCP {
        return Err(ParseError::Unsupported);
    }
    parse_tcp(segment)?;

    let mut acc = pseudo_header_sum(header.src, header.dst, IPPROTO_TCP, segment.len())?;
    acc = add_bytes(acc, &segment[..TCP_CHECKSUM_OFFSET]);
    acc = add_bytes(acc, &segment[TCP_CHECKSUM_OFFSET + 2..]);
    Ok(fold_checksum(acc))
}

/// Rewrites the TCP checksum in place.
///
/// Part of the mutating repair API, which is IPv4 TCP only: any other IPv4
/// protocol is refused with `ParseError::Unsupported` and left untouched.
pub fn fix_tcp_checksum(packet: &mut [u8]) -> Result<(), ParseError> {
    let (offset, value) = {
        let (header, segment) = parse_ipv4(packet)?;
        if header.protocol != IPPROTO_TCP {
            return Err(ParseError::Unsupported);
        }
        parse_tcp(segment)?;

        let mut acc = pseudo_header_sum(header.src, header.dst, IPPROTO_TCP, segment.len())?;
        acc = add_bytes(acc, &segment[..TCP_CHECKSUM_OFFSET]);
        acc = add_bytes(acc, &segment[TCP_CHECKSUM_OFFSET + 2..]);
        (
            usize::from(header.header_len) + TCP_CHECKSUM_OFFSET,
            fold_checksum(acc),
        )
    };

    packet[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Adds the big-endian 16-bit words of `data` to `acc` without folding carries.
fn add_bytes(mut acc: u64, data: &[u8]) -> u64 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        acc += u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [tail] = chunks.remainder() {
        acc += u64::from(*tail) << 8;
    }
    acc
}

/// Folds carries back into the low 16 bits.
fn fold(mut acc: u64) -> u16 {
    while acc > u64::from(u16::MAX) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// One's complement of a folded sum, with zero encoded as `0xFFFF`.
fn complement(sum: u16) -> u16 {
    let value = !sum;
    if value == 0 {
        u16::MAX
    } else {
        value
    }
}

fn fold_checksum(acc: u64) -> u16 {
    complement(fold(acc))
}

/// Computes the header checksum with the checksum field treated as zero.
fn header_checksum(packet: &[u8], header_len: usize) -> u16 {
    let mut acc = add_bytes(0, &packet[..IPV4_CHECKSUM_OFFSET]);
    acc = add_bytes(acc, &packet[IPV4_CHECKSUM_OFFSET + 2..header_len]);
    fold_checksum(acc)
}

/// Sums the IPv4 pseudo header used by transport checksums.
fn pseudo_header_sum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    len: usize,
) -> Result<u64, ParseError> {
    let len = u16::try_from(len).map_err(|_| ParseError::Malformed)?;

    let mut acc = add_bytes(0, &src.octets());
    acc = add_bytes(acc, &dst.octets());
    acc = add_bytes(acc, &[0, protocol]);
    Ok(acc + u64::from(len))
}
