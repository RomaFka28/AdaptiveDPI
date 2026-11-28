//! Five-tuple identity of a transport flow.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Transport protocol tracked by the MVP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Transmission Control Protocol. The only protocol the MVP may mutate.
    Tcp,
    /// User Datagram Protocol. Parsed for exclusion only and never mutated.
    Udp,
}

/// Direction-independent identity of a transport flow.
///
/// The model keeps addresses generic (IpAddr); the packet layer enforces the
/// IPv4-only MVP filter. Equality and hashing are structural over all fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowKey {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Source TCP or UDP port.
    pub src_port: u16,
    /// Destination TCP or UDP port.
    pub dst_port: u16,
    /// Transport protocol.
    pub protocol: Protocol,
}

impl FlowKey {
    /// Creates a flow key from its five components.
    #[must_use]
    pub const fn new(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        protocol: Protocol,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
        }
    }

    /// Returns the key with source and destination swapped.
    ///
    /// Useful for matching response packets to the same flow.
    #[must_use]
    pub const fn reversed(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
            protocol: self.protocol,
        }
    }
}
