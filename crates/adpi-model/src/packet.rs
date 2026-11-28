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

/// Direction and flags attached to captured packet bytes.
///
/// This is a pure-Rust subset of the WinDivert address structure. It carries
/// only what policy needs; driver-specific fields stay in the Windows adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PacketAddr {
    /// Direction the packet was observed in.
    pub direction: PacketDirection,
    /// Whether the packet originated on the loopback path.
    pub loopback: bool,
    /// Whether the packet was injected by another WinDivert user.
    pub impostor: bool,
}

impl PacketAddr {
    /// Creates address metadata with both flags cleared.
    #[must_use]
    pub const fn new(direction: PacketDirection) -> Self {
        Self {
            direction,
            loopback: false,
            impostor: false,
        }
    }

    /// Creates outbound metadata with both flags cleared.
    #[must_use]
    pub const fn outbound() -> Self {
        Self::new(PacketDirection::Outbound)
    }

    /// Creates inbound metadata with both flags cleared.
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
