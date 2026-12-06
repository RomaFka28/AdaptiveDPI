//! Packet bytes and capture metadata exchanged through the packet ports.

use serde::{Deserialize, Serialize};

/// Direction in which a packet was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketDirection {
    /// Packet leaving the machine.
    Outbound,
    /// Packet arriving at the machine.
    Inbound,
}

/// Direction and metadata attached to captured packet bytes.
///
/// This is a pure-Rust subset of the WinDivert address structure: enough for
/// the core to interpret a packet and for the Windows adapter to reinject it.
/// It carries no driver handles.
///
/// Defaults are conservative. Interface indices and the timestamp are zero,
/// meaning unknown; ipv6 is false because the MVP accepts only IPv4; every
/// checksum flag is false, meaning the checksum was not validated and must be
/// recalculated before reinjection. The one send directive,
/// `preserve_tcp_checksum`, is also false: only a synthetic packet that
/// deliberately carries a wrong checksum may turn it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PacketAddr {
    /// Direction the packet was observed in.
    pub direction: PacketDirection,
    /// Whether the packet originated on the loopback path.
    pub loopback: bool,
    /// Whether the packet was injected by another WinDivert user.
    pub impostor: bool,
    /// Index of the network interface the packet was captured on.
    ///
    /// Zero means unknown. The Windows adapter copies it from WinDivert.
    pub if_idx: u32,
    /// Index of the sub-interface (for example a VLAN) within if_idx.
    ///
    /// Zero means unknown.
    pub sub_if_idx: u32,
    /// Opaque timestamp reported by the capture adapter.
    ///
    /// Zero means unavailable. Units are adapter-defined; WinDivert reports a
    /// 64-bit driver timestamp.
    pub timestamp: i64,
    /// Whether the captured bytes are an IPv6 packet.
    ///
    /// Policy rejects IPv6 in the MVP, but the flag keeps capture metadata
    /// lossless for diagnostics and exclusion paths.
    pub ipv6: bool,
    /// Whether the IPv4 header checksum was validated by the capture layer.
    pub ip_checksum: bool,
    /// Whether the TCP checksum was validated by the capture layer.
    pub tcp_checksum: bool,
    /// Whether the UDP checksum was validated by the capture layer.
    pub udp_checksum: bool,
    /// Send directive: leave the TCP checksum bytes exactly as they are.
    ///
    /// This is not capture metadata and is never copied from a captured
    /// packet. A synthetic packet whose TCP checksum is deliberately wrong
    /// (`badsum`) sets it so the adapter reports the checksum as valid and
    /// WinDivert does not recalculate it on transmit. It must stay off for
    /// every packet that has to reach the peer intact.
    #[serde(default)]
    pub preserve_tcp_checksum: bool,
}

impl PacketAddr {
    /// Creates address metadata with conservative defaults.
    ///
    /// Direction is the only non-zero field; see the type documentation for
    /// the meaning of each default.
    #[must_use]
    pub const fn new(direction: PacketDirection) -> Self {
        Self {
            direction,
            loopback: false,
            impostor: false,
            if_idx: 0,
            sub_if_idx: 0,
            timestamp: 0,
            ipv6: false,
            ip_checksum: false,
            tcp_checksum: false,
            udp_checksum: false,
            preserve_tcp_checksum: false,
        }
    }

    /// Creates outbound metadata with conservative defaults.
    #[must_use]
    pub const fn outbound() -> Self {
        Self::new(PacketDirection::Outbound)
    }

    /// Creates inbound metadata with conservative defaults.
    #[must_use]
    pub const fn inbound() -> Self {
        Self::new(PacketDirection::Inbound)
    }

    /// Sets the loopback flag.
    #[must_use]
    pub const fn with_loopback(mut self, loopback: bool) -> Self {
        self.loopback = loopback;
        self
    }

    /// Sets the impostor flag.
    #[must_use]
    pub const fn with_impostor(mut self, impostor: bool) -> Self {
        self.impostor = impostor;
        self
    }

    /// Sets the capture interface index.
    #[must_use]
    pub const fn with_if_idx(mut self, if_idx: u32) -> Self {
        self.if_idx = if_idx;
        self
    }

    /// Sets the capture sub-interface index.
    #[must_use]
    pub const fn with_sub_if_idx(mut self, sub_if_idx: u32) -> Self {
        self.sub_if_idx = sub_if_idx;
        self
    }

    /// Sets the opaque capture timestamp.
    #[must_use]
    pub const fn with_timestamp(mut self, timestamp: i64) -> Self {
        self.timestamp = timestamp;
        self
    }

    /// Marks the packet as IPv6.
    #[must_use]
    pub const fn with_ipv6(mut self, ipv6: bool) -> Self {
        self.ipv6 = ipv6;
        self
    }

    /// Sets the IPv4 checksum-validated flag.
    #[must_use]
    pub const fn with_ip_checksum(mut self, ip_checksum: bool) -> Self {
        self.ip_checksum = ip_checksum;
        self
    }

    /// Sets the TCP checksum-validated flag.
    #[must_use]
    pub const fn with_tcp_checksum(mut self, tcp_checksum: bool) -> Self {
        self.tcp_checksum = tcp_checksum;
        self
    }

    /// Sets the UDP checksum-validated flag.
    #[must_use]
    pub const fn with_udp_checksum(mut self, udp_checksum: bool) -> Self {
        self.udp_checksum = udp_checksum;
        self
    }

    /// Sets the send directive to keep the TCP checksum bytes as they are.
    ///
    /// Only a synthetic packet with a deliberately wrong checksum may use it;
    /// the adapter then sets the `TCP_CHECKSUM` flag instead of letting
    /// WinDivert recalculate the checksum.
    #[must_use]
    pub const fn with_preserve_tcp_checksum(mut self, preserve_tcp_checksum: bool) -> Self {
        self.preserve_tcp_checksum = preserve_tcp_checksum;
        self
    }
}

/// One captured packet and the metadata needed to interpret and reinject it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketRecord {
    /// Raw IP packet bytes as captured, including the IP header.
    pub bytes: Vec<u8>,
    /// Capture metadata attached to the bytes.
    pub addr: PacketAddr,
}

impl PacketRecord {
    /// Creates a record from packet bytes and capture metadata.
    pub fn new(bytes: impl Into<Vec<u8>>, addr: PacketAddr) -> Self {
        Self {
            bytes: bytes.into(),
            addr,
        }
    }

    /// Returns the packet length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns true when the record carries no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}
