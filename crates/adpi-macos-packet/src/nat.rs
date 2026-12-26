//! Tier 1 stateless-safe outbound NAT tracking table and DNAT checksum rewrite
//! (pure Rust, zero `unsafe`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use adpi_packet::checksum::{
    checksum16, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum,
};
use adpi_packet::ip::{IPPROTO_TCP, IPPROTO_UDP};
use adpi_packet::{IPV4_MIN_HEADER_LEN, TCP_MIN_HEADER_LEN, UDP_MIN_HEADER_LEN};

/// Maximum number of concurrently tracked outbound flows.
pub const MAX_NAT_FLOWS: usize = 4096;
/// Idle timeout after which a tracked flow expires.
pub const NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Offset of the IPv4 header checksum field.
const IPV4_CHECKSUM_OFFSET: usize = 10;
/// Offset of the IPv4 source address field.
const IPV4_SRC_OFFSET: usize = 12;
/// Offset of the IPv4 destination address field.
const IPV4_DST_OFFSET: usize = 16;
/// Offset of the UDP checksum field inside a UDP header.
const UDP_CHECKSUM_OFFSET: usize = 6;

/// Flow key uniquely identifying a local TCP/UDP socket talking to a remote endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NatKey {
    pub proto: u8,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

#[derive(Clone, Copy, Debug)]
struct NatEntry {
    last_seen: Duration,
    strategy: &'static str,
}

/// Bounded NAT flow table with idle expiry.
#[derive(Default)]
pub struct NatTable {
    entries: HashMap<NatKey, NatEntry>,
}

impl NatTable {
    /// Create an empty NAT table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_or_update(
        &mut self,
        key: NatKey,
        strategy: Option<&'static str>,
        now: Duration,
    ) -> NatKey {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_seen = now;
            if let Some(strat) = strategy {
                entry.strategy = strat;
            }
            return key;
        }
        if self.entries.len() >= MAX_NAT_FLOWS {
            self.entries
                .retain(|_, entry| now.saturating_sub(entry.last_seen) < NAT_IDLE_TIMEOUT);
        }
        if self.entries.len() >= MAX_NAT_FLOWS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            key,
            NatEntry {
                last_seen: now,
                strategy: strategy.unwrap_or("direct"),
            },
        );
        key
    }

    /// Record an outbound non-fragmented IPv4 TCP/UDP packet.
    ///
    /// Defaults `strategy` to `"direct"` on insert and preserves any existing
    /// strategy on update. Evicts expired entries (and the oldest active entry
    /// if still full) when at [`MAX_NAT_FLOWS`]. Returns `Some(key)` when
    /// tracked, or `None` if the packet is not a valid non-fragmented IPv4
    /// TCP/UDP packet.
    pub fn track_outbound(&mut self, ip_packet: &[u8], now: Duration) -> Option<NatKey> {
        let key = parse_outbound_key(ip_packet)?;
        Some(self.insert_or_update(key, None, now))
    }

    /// Record an outbound non-fragmented IPv4 TCP/UDP packet and store/update
    /// the selected `strategy` name for adaptive outcome attribution.
    pub fn track_outbound_with_strategy(
        &mut self,
        ip_packet: &[u8],
        strategy: &'static str,
        now: Duration,
    ) -> Option<NatKey> {
        let key = parse_outbound_key(ip_packet)?;
        Some(self.insert_or_update(key, Some(strategy), now))
    }

    /// Check whether an inbound IPv4 TCP/UDP packet matches an active,
    /// non-expired tracked outbound flow. Refreshes `last_seen` on match.
    pub fn matches_inbound(&mut self, ip_packet: &[u8], now: Duration) -> bool {
        self.matches_inbound_with_strategy(ip_packet, now).is_some()
    }

    /// Match an inbound IPv4 TCP/UDP packet against an active, non-expired
    /// tracked outbound flow, returning `(strategy, remote_ip, tcp_flags)`.
    ///
    /// `tcp_flags` is `0` for UDP packets and byte 13 of the TCP header for TCP packets.
    pub fn matches_inbound_with_strategy(
        &mut self,
        ip_packet: &[u8],
        now: Duration,
    ) -> Option<(&'static str, Ipv4Addr, u8)> {
        let (key, tcp_flags) = parse_inbound_key_with_flags(ip_packet)?;
        if let Some(entry) = self.entries.get_mut(&key) {
            if now.saturating_sub(entry.last_seen) < NAT_IDLE_TIMEOUT {
                entry.last_seen = now;
                return Some((entry.strategy, key.remote_ip, tcp_flags));
            }
            self.entries.remove(&key);
        }
        None
    }

    /// Number of currently stored flow entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the table contains no flow entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Rewrite the destination IPv4 address of an inbound packet and recompute IPv4
/// header and TCP/UDP checksums using `adpi_packet::checksum`.
///
/// Returns `None` for non-IPv4, truncated, or fragmented packets.
#[must_use]
pub fn rewrite_dst_ipv4(packet: &[u8], new_dst: Ipv4Addr) -> Option<Vec<u8>> {
    if packet.len() < IPV4_MIN_HEADER_LEN || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || packet.len() < total_len {
        return None;
    }
    // Leave fragmented packets untouched (checksums apply to the reassembled packet).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    let protocol = packet[9];
    let src = Ipv4Addr::new(
        packet[IPV4_SRC_OFFSET],
        packet[IPV4_SRC_OFFSET + 1],
        packet[IPV4_SRC_OFFSET + 2],
        packet[IPV4_SRC_OFFSET + 3],
    );
    let segment = &packet[ihl..total_len];

    let mut out = packet[..total_len].to_vec();
    out[IPV4_DST_OFFSET..IPV4_DST_OFFSET + 4].copy_from_slice(&new_dst.octets());

    match protocol {
        IPPROTO_TCP => {
            fix_ipv4_checksum(&mut out).ok()?;
            fix_tcp_checksum(&mut out).ok()?;
        }
        IPPROTO_UDP => {
            if segment.len() < UDP_MIN_HEADER_LEN {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
            if udp_len < UDP_MIN_HEADER_LEN || udp_len > segment.len() {
                return None;
            }
            let hdr_sum = ipv4_header_checksum(&out).ok()?;
            out[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&hdr_sum.to_be_bytes());
            let udp_len_u16 = u16::try_from(udp_len).ok()?;
            let udp_slice = &segment[..udp_len];
            let mut pseudo_and_udp = Vec::with_capacity(12 + udp_len);
            pseudo_and_udp.extend_from_slice(&src.octets());
            pseudo_and_udp.extend_from_slice(&new_dst.octets());
            pseudo_and_udp.extend_from_slice(&[0, IPPROTO_UDP]);
            pseudo_and_udp.extend_from_slice(&udp_len_u16.to_be_bytes());
            pseudo_and_udp.extend_from_slice(udp_slice);
            pseudo_and_udp[12 + UDP_CHECKSUM_OFFSET..12 + UDP_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&[0, 0]);
            let udp_sum = checksum16(&pseudo_and_udp);
            let cksum_off = ihl + UDP_CHECKSUM_OFFSET;
            out[cksum_off..cksum_off + 2].copy_from_slice(&udp_sum.to_be_bytes());
        }
        _ => {
            let hdr_sum = ipv4_header_checksum(&out).ok()?;
            out[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&hdr_sum.to_be_bytes());
        }
    }

    Some(out)
}

fn parse_ipv4_l4(ip_packet: &[u8]) -> Option<(u8, Ipv4Addr, Ipv4Addr, u16, u16, u8)> {
    if ip_packet.len() < IPV4_MIN_HEADER_LEN || (ip_packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip_packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ip_packet.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip_packet[2], ip_packet[3]]));
    if total_len < ihl || ip_packet.len() < total_len {
        return None;
    }
    let flags_frag = u16::from_be_bytes([ip_packet[6], ip_packet[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    let proto = ip_packet[9];
    let min_l4 = match proto {
        IPPROTO_TCP => TCP_MIN_HEADER_LEN,
        IPPROTO_UDP => UDP_MIN_HEADER_LEN,
        _ => return None,
    };
    let segment = &ip_packet[ihl..total_len];
    if segment.len() < min_l4 {
        return None;
    }
    let src_ip = Ipv4Addr::new(
        ip_packet[IPV4_SRC_OFFSET],
        ip_packet[IPV4_SRC_OFFSET + 1],
        ip_packet[IPV4_SRC_OFFSET + 2],
        ip_packet[IPV4_SRC_OFFSET + 3],
    );
    let dst_ip = Ipv4Addr::new(
        ip_packet[IPV4_DST_OFFSET],
        ip_packet[IPV4_DST_OFFSET + 1],
        ip_packet[IPV4_DST_OFFSET + 2],
        ip_packet[IPV4_DST_OFFSET + 3],
    );
    let src_port = u16::from_be_bytes([segment[0], segment[1]]);
    let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
    let tcp_flags = if proto == IPPROTO_TCP { segment[13] } else { 0 };
    Some((proto, src_ip, dst_ip, src_port, dst_port, tcp_flags))
}

fn parse_outbound_key(ip_packet: &[u8]) -> Option<NatKey> {
    let (proto, _src_ip, dst_ip, src_port, dst_port, _tcp_flags) = parse_ipv4_l4(ip_packet)?;
    Some(NatKey {
        proto,
        local_port: src_port,
        remote_ip: dst_ip,
        remote_port: dst_port,
    })
}

fn parse_inbound_key_with_flags(ip_packet: &[u8]) -> Option<(NatKey, u8)> {
    let (proto, src_ip, _dst_ip, src_port, dst_port, tcp_flags) = parse_ipv4_l4(ip_packet)?;
    Some((
        NatKey {
            proto,
            local_port: dst_port,
            remote_ip: src_ip,
            remote_port: src_port,
        },
        tcp_flags,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[40..].copy_from_slice(payload);
        fix_ipv4_checksum(&mut pkt).unwrap();
        fix_tcp_checksum(&mut pkt).unwrap();
        pkt
    }

    fn build_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let hdr_sum = ipv4_header_checksum(&pkt).unwrap();
        pkt[10..12].copy_from_slice(&hdr_sum.to_be_bytes());
        let udp_sum = compute_udp_checksum(src, dst, &pkt[20..]);
        pkt[26..28].copy_from_slice(&udp_sum.to_be_bytes());
        pkt
    }

    fn compute_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + udp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, IPPROTO_UDP]);
        pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(udp);
        pseudo[18..20].copy_from_slice(&[0, 0]);
        checksum16(&pseudo)
    }

    #[test]
    fn nat_table_insert_match_refresh_and_expire() {
        let mut table = NatTable::new();
        assert!(table.is_empty());

        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let out = build_ipv4_tcp(local, remote, 50000, 443, b"hi");
        let inb = build_ipv4_tcp(remote, local, 443, 50000, b"yo");
        let wrong = build_ipv4_tcp(remote, local, 8443, 50000, b"no");

        let key = table.track_outbound(&out, Duration::from_secs(10)).unwrap();
        assert_eq!(
            key,
            NatKey {
                proto: IPPROTO_TCP,
                local_port: 50000,
                remote_ip: remote,
                remote_port: 443,
            }
        );
        assert_eq!(table.len(), 1);
        assert!(!table.matches_inbound(&wrong, Duration::from_secs(11)));
        assert!(table.matches_inbound(&inb, Duration::from_secs(50)));
        // Refreshed at t=50, so still valid at t=109
        assert!(table.matches_inbound(&inb, Duration::from_secs(109)));
        // Expired at t=109 + 60 = 169
        assert!(!table.matches_inbound(&inb, Duration::from_secs(169)));
        assert!(table.is_empty());
    }

    #[test]
    fn nat_table_enforces_max_flows_cap() {
        let mut table = NatTable::new();
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);

        for i in 0..(MAX_NAT_FLOWS + 10) {
            let port = 10000 + (i as u16);
            let pkt = build_ipv4_udp(local, remote, port, 53, b"q");
            assert!(table
                .track_outbound(&pkt, Duration::from_millis(i as u64))
                .is_some());
        }
        assert_eq!(table.len(), MAX_NAT_FLOWS);
    }

    #[test]
    fn rewrite_dst_ipv4_tcp_updates_ip_and_checksums() {
        let src = Ipv4Addr::new(93, 184, 216, 34);
        let orig_dst = Ipv4Addr::new(192, 168, 1, 50);
        let new_dst = Ipv4Addr::new(10, 20, 30, 40);
        let pkt = build_ipv4_tcp(src, orig_dst, 443, 51234, b"hello");

        let rewritten = rewrite_dst_ipv4(&pkt, new_dst).unwrap();
        assert_eq!(&rewritten[16..20], &new_dst.octets());

        // IPv4 header checksum verifies to 0xffff with checksum16 (ones'-complement zero).
        assert_eq!(checksum16(&rewritten[..20]), 0xffff);

        // TCP checksum verifies via pseudo-header + segment.
        let mut pseudo = Vec::with_capacity(12 + rewritten.len() - 20);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&new_dst.octets());
        pseudo.extend_from_slice(&[0, IPPROTO_TCP]);
        pseudo.extend_from_slice(&((rewritten.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&rewritten[20..]);
        assert_eq!(checksum16(&pseudo), 0xffff);
    }

    #[test]
    fn rewrite_dst_ipv4_udp_updates_ip_and_checksums() {
        let src = Ipv4Addr::new(8, 8, 8, 8);
        let orig_dst = Ipv4Addr::new(192, 168, 1, 50);
        let new_dst = Ipv4Addr::new(10, 20, 30, 40);
        let pkt = build_ipv4_udp(src, orig_dst, 53, 54321, b"dns!");

        let rewritten = rewrite_dst_ipv4(&pkt, new_dst).unwrap();
        assert_eq!(&rewritten[16..20], &new_dst.octets());

        assert_eq!(checksum16(&rewritten[..20]), 0xffff);

        let expected_udp = compute_udp_checksum(src, new_dst, &rewritten[20..]);
        let actual_udp = u16::from_be_bytes([rewritten[26], rewritten[27]]);
        assert_eq!(actual_udp, expected_udp);
    }

    #[test]
    fn rewrite_dst_ipv4_udp_ignores_trailing_padding() {
        let src = Ipv4Addr::new(8, 8, 8, 8);
        let orig_dst = Ipv4Addr::new(192, 168, 1, 50);
        let new_dst = Ipv4Addr::new(10, 20, 30, 40);
        let unpadded = build_ipv4_udp(src, orig_dst, 53, 54321, b"dns!");
        let expected = rewrite_dst_ipv4(&unpadded, new_dst).unwrap();

        let mut padded = unpadded.clone();
        padded.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let new_total = padded.len() as u16;
        padded[2..4].copy_from_slice(&new_total.to_be_bytes());
        let hdr_sum = ipv4_header_checksum(&padded).unwrap();
        padded[10..12].copy_from_slice(&hdr_sum.to_be_bytes());

        let rewritten = rewrite_dst_ipv4(&padded, new_dst).unwrap();
        assert_eq!(checksum16(&rewritten[..20]), 0xffff);
        assert_eq!(&rewritten[26..28], &expected[26..28]);
        assert_eq!(&rewritten[padded.len() - 4..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn nat_table_tracks_strategy_and_returns_tcp_flags() {
        let mut table = NatTable::new();
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let out = build_ipv4_tcp(local, remote, 50001, 443, b"hi");
        let mut syn_ack = build_ipv4_tcp(remote, local, 443, 50001, b"");
        syn_ack[33] = 0x12; // SYN | ACK
        fix_tcp_checksum(&mut syn_ack).unwrap();

        assert!(table
            .track_outbound_with_strategy(&out, "fake_tls", Duration::from_secs(1))
            .is_some());
        assert_eq!(
            table.matches_inbound_with_strategy(&syn_ack, Duration::from_secs(2)),
            Some(("fake_tls", remote, 0x12))
        );

        // Updating without explicit strategy preserves the stored strategy.
        assert!(table.track_outbound(&out, Duration::from_secs(3)).is_some());
        assert_eq!(
            table.matches_inbound_with_strategy(&syn_ack, Duration::from_secs(4)),
            Some(("fake_tls", remote, 0x12))
        );

        // UDP inbound returns tcp_flags == 0.
        let udp_out = build_ipv4_udp(local, remote, 51000, 443, b"q");
        let udp_in = build_ipv4_udp(remote, local, 443, 51000, b"a");
        assert!(table
            .track_outbound_with_strategy(&udp_out, "direct", Duration::from_secs(5))
            .is_some());
        assert_eq!(
            table.matches_inbound_with_strategy(&udp_in, Duration::from_secs(6)),
            Some(("direct", remote, 0))
        );
    }

    #[test]
    fn rejects_fragmented_packets() {
        let mut pkt = build_ipv4_tcp(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            1234,
            443,
            b"frag",
        );
        // Set fragment offset = 1.
        pkt[7] = 1;
        let mut table = NatTable::new();
        assert!(table.track_outbound(&pkt, Duration::from_secs(1)).is_none());
        assert!(!table.matches_inbound(&pkt, Duration::from_secs(1)));
        assert!(rewrite_dst_ipv4(&pkt, Ipv4Addr::new(10, 0, 0, 2)).is_none());
    }
}
