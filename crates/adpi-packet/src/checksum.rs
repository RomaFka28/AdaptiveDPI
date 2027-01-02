//! Internet checksums (RFC 1071) and in-place repair for IPv4/IPv6 TCP.
//!
//! A strategy that edits a header or payload invalidates the checksum, so the
//! bytes have to be repaired before reinjection. The mutating repair API
//! (`fix_tcp_checksum`) supports both IPv4 and IPv6 TCP; `fix_ipv4_checksum`
//! is IPv4 TCP only and returns `ParseError::Unsupported` for IPv6 or non-TCP.
//! The pure checksum helpers such as `ipv4_header_checksum` stay
//! protocol-agnostic.
//! The parser never rejects a packet because a captured checksum is stale:
//! hardware offload and capture order make the field unreliable, and dropping
//! the packet would break fail-open.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ip::{parse_ip, parse_ipv4, IpHeader, IPPROTO_TCP, IPPROTO_UDP};
use crate::tcp::parse_tcp;
use crate::udp::parse_udp;
use crate::view::ParseError;

/// Offset of the checksum field inside an IPv4 header.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// Offset of the checksum field inside a TCP header.
const TCP_CHECKSUM_OFFSET: usize = 16;

/// Offset of the checksum field inside a UDP header.
const UDP_CHECKSUM_OFFSET: usize = 6;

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
/// the payload and the IPv4 or IPv6 pseudo header, so a TTL / hop limit change
/// alone leaves it valid.
pub fn tcp_checksum(packet: &[u8]) -> Result<u16, ParseError> {
    let (header, segment) = parse_ip(packet)?;
    if header.protocol() != IPPROTO_TCP {
        return Err(ParseError::Unsupported);
    }
    parse_tcp(segment)?;

    match header {
        IpHeader::V4(h) => {
            transport_checksum(h.src, h.dst, IPPROTO_TCP, segment, TCP_CHECKSUM_OFFSET)
        }
        IpHeader::V6(h) => ipv6_tcp_checksum(h.src, h.dst, segment),
    }
}

/// Rewrites the TCP checksum in place.
///
/// Supports both IPv4 TCP and IPv6 TCP. Any other protocol is refused with
/// `ParseError::Unsupported` and left untouched.
pub fn fix_tcp_checksum(packet: &mut [u8]) -> Result<(), ParseError> {
    let (offset, value) = {
        let (header, segment) = parse_ip(packet)?;
        if header.protocol() != IPPROTO_TCP {
            return Err(ParseError::Unsupported);
        }
        parse_tcp(segment)?;

        let value = match header {
            IpHeader::V4(h) => {
                transport_checksum(h.src, h.dst, IPPROTO_TCP, segment, TCP_CHECKSUM_OFFSET)?
            }
            IpHeader::V6(h) => ipv6_tcp_checksum(h.src, h.dst, segment)?,
        };
        (header.header_len() + TCP_CHECKSUM_OFFSET, value)
    };

    packet[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Returns the value the TCP checksum field should hold for an IPv6/TCP segment.
///
/// Uses the RFC 8200 §8.1 IPv6 pseudo-header (16-byte src, 16-byte dst, 32-bit
/// upper-layer packet length, 3 zero bytes + next header).
pub fn ipv6_tcp_checksum(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> Result<u16, ParseError> {
    parse_tcp(segment)?;
    transport_checksum_v6(src, dst, IPPROTO_TCP, segment, TCP_CHECKSUM_OFFSET)
}

/// Returns the value the UDP checksum field should hold for an IPv6/UDP segment.
///
/// Uses the RFC 8200 §8.1 IPv6 pseudo-header.
pub fn ipv6_udp_checksum(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> Result<u16, ParseError> {
    parse_udp(segment)?;
    transport_checksum_v6(src, dst, IPPROTO_UDP, segment, UDP_CHECKSUM_OFFSET)
}

/// Returns the value the UDP checksum field should hold for an IPv4/UDP segment.
///
/// The checksum field itself is treated as zero, and a computed zero is encoded
/// as `0xFFFF` as required for UDP over IPv4.
pub(crate) fn ipv4_udp_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    segment: &[u8],
) -> Result<u16, ParseError> {
    parse_udp(segment)?;
    transport_checksum(src, dst, IPPROTO_UDP, segment, UDP_CHECKSUM_OFFSET)
}

/// Computes a transport checksum over an IPv6 pseudo header and segment with
/// its checksum field treated as zero.
fn transport_checksum_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    segment: &[u8],
    checksum_offset: usize,
) -> Result<u16, ParseError> {
    let mut acc = pseudo_header_sum_v6(src, dst, next_header, segment.len())?;
    acc = add_bytes(acc, &segment[..checksum_offset]);
    acc = add_bytes(acc, &segment[checksum_offset + 2..]);
    Ok(fold_checksum(acc))
}

/// Computes a transport checksum over an IPv4 pseudo header and segment with
/// its checksum field treated as zero.
fn transport_checksum(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    segment: &[u8],
    checksum_offset: usize,
) -> Result<u16, ParseError> {
    let mut acc = pseudo_header_sum(src, dst, protocol, segment.len())?;
    acc = add_bytes(acc, &segment[..checksum_offset]);
    acc = add_bytes(acc, &segment[checksum_offset + 2..]);
    Ok(fold_checksum(acc))
}

/// Adds the big-endian 16-bit words of `data` to `acc`, folding carries.
///
/// Eight bytes are read as a single big-endian `u64`. Its four 16-bit lanes sit
/// at shifts of 0, 16, 32 and 48 bits, and a shift by 16 bits leaves the value
/// unchanged modulo the one's-complement modulus `0xFFFF`, so summing whole
/// blocks and folding the carries at the end gives exactly the same sum as
/// adding one 16-bit word at a time.
///
/// The accumulator is `u128` on purpose: a packed block can be close to `2^64`,
/// so a `u64` accumulator would lose carries after the first block. Each block
/// adds less than `2^64`, a slice holds at most `2^61` blocks, and
/// `2^61 * 2^64` still fits into 128 bits, so nothing overflows.
fn add_bytes(acc: u64, data: &[u8]) -> u64 {
    let mut sum = u128::from(acc);
    let (chunks, remaining) = data.as_chunks::<8>();
    for chunk in chunks {
        sum += u128::from(u64::from_be_bytes(*chunk));
    }
    let (words, remainder) = remaining.as_chunks::<2>();
    for chunk in words {
        sum += u128::from(u16::from_be_bytes(*chunk));
    }
    if let [tail] = remainder {
        sum += u128::from(*tail) << 8;
    }
    fold128(sum)
}

/// Folds 128-bit carries back into the low 16 bits.
fn fold128(mut acc: u128) -> u64 {
    while acc > u128::from(u16::MAX) {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u64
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

/// Sums the RFC 8200 §8.1 IPv6 pseudo header used by transport checksums.
fn pseudo_header_sum_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    len: usize,
) -> Result<u64, ParseError> {
    let len = u32::try_from(len).map_err(|_| ParseError::Malformed)?;

    let mut acc = add_bytes(0, &src.octets());
    acc = add_bytes(acc, &dst.octets());
    acc = add_bytes(acc, &len.to_be_bytes());
    acc = add_bytes(acc, &[0, 0, 0, next_header]);
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::sum16;

    /// Independent RFC 1071 reference: one big-endian 16-bit word at a time.
    fn reference(data: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            acc += u32::from(u16::from_be_bytes(*chunk));
        }
        if let [tail] = remainder {
            acc += u32::from(*tail) << 8;
        }
        while acc > u32::from(u16::MAX) {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }

    /// Deterministic pseudo-random bytes of the requested length.
    fn sample(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    #[test]
    fn sum16_matches_word_loop_for_short_and_odd_buffers() {
        for len in 0..=64 {
            let data = sample(len);
            assert_eq!(sum16(&data), reference(&data), "length {len}");
            // All-ones words hit the zero-residue edge of the carry fold.
            let ones = vec![0xff_u8; len];
            assert_eq!(sum16(&ones), reference(&ones), "ones length {len}");
        }
        // Whole eight-byte blocks with an even and an odd tail.
        for len in [65_usize, 67, 1500, 1501, 4096] {
            let data = sample(len);
            assert_eq!(sum16(&data), reference(&data), "length {len}");
        }
    }

    proptest! {
        #[test]
        fn sum16_matches_word_loop_for_random_buffers(
            data in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            prop_assert_eq!(sum16(&data), reference(&data));
        }
    }
}
