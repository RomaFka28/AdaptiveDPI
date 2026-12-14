//! Synthetic ICMPv4 Port Unreachable builder for fast QUIC rejection.
//!
//! When an allowlisted domain attempts QUIC over UDP/443, injecting a valid
//! inbound ICMPv4 Type 3 Code 3 (Port Unreachable) packet lets browsers fall
//! back to TCP+TLS immediately instead of waiting for the QUIC handshake
//! timeout.

use crate::checksum::checksum16;
use crate::ip::{IPPROTO_UDP, IPV4_MIN_HEADER_LEN};

/// IPv4 protocol number for ICMP.
pub const IPPROTO_ICMP: u8 = 1;
/// ICMPv4 Type 3: Destination Unreachable.
pub const ICMP_TYPE_DEST_UNREACHABLE: u8 = 3;
/// ICMPv4 Code 3: Port Unreachable.
pub const ICMP_CODE_PORT_UNREACHABLE: u8 = 3;
/// Fixed ICMPv4 header length in bytes.
pub const ICMP_HEADER_LEN: usize = 8;
/// RFC 792 requires quoting the original IPv4 header plus the first 8 bytes of payload.
const QUOTED_TRANSPORT_BYTES: usize = 8;

/// Builds a valid inbound IPv4 ICMP Port Unreachable response for an outbound
/// IPv4 UDP packet.
///
/// Returns `None` when `outbound_ipv4` is not an unfragmented IPv4 UDP packet
/// with at least its full IPv4 header plus 8 bytes of UDP header.
#[must_use]
pub fn build_icmp_port_unreachable(outbound_ipv4: &[u8]) -> Option<Vec<u8>> {
    if outbound_ipv4.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    if (outbound_ipv4[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(outbound_ipv4[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || outbound_ipv4.len() < ihl + QUOTED_TRANSPORT_BYTES {
        return None;
    }
    if outbound_ipv4[9] != IPPROTO_UDP {
        return None;
    }

    let quoted_len = ihl + QUOTED_TRANSPORT_BYTES;
    let total_len = IPV4_MIN_HEADER_LEN + ICMP_HEADER_LEN + quoted_len;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut packet = vec![0u8; total_len];

    // IPv4 header (20 bytes), swapping src and dst addresses.
    packet[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    packet[1] = 0; // DSCP / ECN
    packet[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    packet[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    packet[6..8].copy_from_slice(&0u16.to_be_bytes()); // Flags / Fragment Offset
    packet[8] = 64; // TTL
    packet[9] = IPPROTO_ICMP;
    // Swap original dst (16..20) -> new src (12..16), original src (12..16) -> new dst (16..20).
    packet[12..16].copy_from_slice(&outbound_ipv4[16..20]);
    packet[16..20].copy_from_slice(&outbound_ipv4[12..16]);

    let ip_cksum = checksum16(&packet[..IPV4_MIN_HEADER_LEN]);
    packet[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMP header (8 bytes) + quoted original IPv4 header + 8 bytes of UDP header.
    let icmp_start = IPV4_MIN_HEADER_LEN;
    packet[icmp_start] = ICMP_TYPE_DEST_UNREACHABLE;
    packet[icmp_start + 1] = ICMP_CODE_PORT_UNREACHABLE;
    // bytes 2..4 checksum (computed below), bytes 4..8 unused (zero)
    packet[icmp_start + ICMP_HEADER_LEN..].copy_from_slice(&outbound_ipv4[..quoted_len]);

    let icmp_cksum = checksum16(&packet[icmp_start..]);
    packet[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_cksum.to_be_bytes());

    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::sum16;

    fn sample_ipv4_udp() -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 8 + 16];
        pkt[0] = 0x45;
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]); // src
        pkt[16..20].copy_from_slice(&[142, 250, 74, 14]); // dst
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes()); // src port
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dst port
        pkt[24..26].copy_from_slice(&24u16.to_be_bytes()); // udp len
        pkt
    }

    #[test]
    fn builds_valid_icmp_port_unreachable_with_swapped_ips_and_checksums() {
        let udp = sample_ipv4_udp();
        let icmp = build_icmp_port_unreachable(&udp).expect("builds icmp");

        assert_eq!(icmp.len(), 20 + 8 + 20 + 8);
        assert_eq!(icmp[0], 0x45);
        assert_eq!(icmp[9], IPPROTO_ICMP);
        assert_eq!(&icmp[12..16], &[142, 250, 74, 14]);
        assert_eq!(&icmp[16..20], &[192, 168, 1, 10]);
        assert_eq!(sum16(&icmp[..20]), 0xFFFF, "IPv4 checksum must verify");
        assert_eq!(icmp[20], ICMP_TYPE_DEST_UNREACHABLE);
        assert_eq!(icmp[21], ICMP_CODE_PORT_UNREACHABLE);
        assert_eq!(sum16(&icmp[20..]), 0xFFFF, "ICMP checksum must verify");
        assert_eq!(&icmp[28..56], &udp[..28]);
    }

    #[test]
    fn rejects_non_udp_or_truncated_packets() {
        assert!(build_icmp_port_unreachable(&[0x45; 19]).is_none());
        let mut tcp = sample_ipv4_udp();
        tcp[9] = 6;
        assert!(build_icmp_port_unreachable(&tcp).is_none());
        let mut ipv6 = sample_ipv4_udp();
        ipv6[0] = 0x60;
        assert!(build_icmp_port_unreachable(&ipv6).is_none());
    }
}
