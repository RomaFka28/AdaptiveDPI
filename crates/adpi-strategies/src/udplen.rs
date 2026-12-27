//! Opt-in UDP padding strategy (`udplen`).
//!
//! Appends a fixed number of zero bytes to outbound IPv4/UDP datagrams while
//! keeping IPv4/UDP length fields and checksums valid. If padding would exceed
//! `max_mtu` or the packet is not an unfragmented IPv4/UDP datagram, the plan
//! falls back to fail-open Direct.

use adpi_packet::{
    pad_udp_datagram, PacketView, DEFAULT_IPV4_MTU, UDP_PADDING_MAX, UDP_PADDING_MIN,
};

use crate::plan::{self, TransformPlan};
use crate::ProfileError;

/// Minimum accepted path MTU limit in bytes (RFC 791 IPv4 minimum).
const MIN_MAX_MTU: usize = 576;

/// Maximum accepted path MTU limit in bytes (IPv4 total length maximum).
const MAX_MAX_MTU: usize = 65_535;

/// Checked parameters for UDP datagram padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpLenProfile {
    increment: usize,
    max_mtu: usize,
}

impl UdpLenProfile {
    /// Creates a padding profile with the default IPv4 MTU limit (`1500`).
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::InvalidUdpLen`] when `increment` is outside
    /// `2..=64`.
    pub fn new(increment: usize) -> Result<Self, ProfileError> {
        Self::with_max_mtu(increment, DEFAULT_IPV4_MTU)
    }

    /// Creates a padding profile with an explicit `max_mtu` limit.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::InvalidUdpLen`] when `increment` is outside
    /// `2..=64` or `max_mtu` is outside `576..=65535`.
    pub fn with_max_mtu(increment: usize, max_mtu: usize) -> Result<Self, ProfileError> {
        if !(UDP_PADDING_MIN..=UDP_PADDING_MAX).contains(&increment)
            || !(MIN_MAX_MTU..=MAX_MAX_MTU).contains(&max_mtu)
        {
            return Err(ProfileError::InvalidUdpLen);
        }
        Ok(Self { increment, max_mtu })
    }

    /// Returns the number of zero padding bytes appended to each datagram.
    #[must_use]
    pub const fn increment(&self) -> usize {
        self.increment
    }

    /// Returns the maximum allowed padded IPv4 packet length in bytes.
    #[must_use]
    pub const fn max_mtu(&self) -> usize {
        self.max_mtu
    }

    /// Pads an IPv4/UDP datagram or returns a fail-open Direct plan.
    #[must_use]
    pub fn apply(&self, packet: &PacketView<'_>) -> TransformPlan {
        let Some(bytes) = pad_udp_datagram(packet.bytes(), self.increment, self.max_mtu) else {
            return TransformPlan::direct_view(packet);
        };
        let address = *packet.addr();
        TransformPlan {
            original: adpi_model::PacketRecord::new(packet.bytes(), address),
            outputs: vec![plan::rewritten(bytes, address)],
            fake_packets: Vec::new(),
            seq_delta: 0,
        }
    }
}
