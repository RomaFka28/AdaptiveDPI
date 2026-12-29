//! Opt-in IPv4 fragmentation strategy for TCP segments and UDP datagrams.
//!
//! Stateless DPI systems often inspect each IPv4 packet independently without
//! reassembling fragments. This profile splits qualifying outbound IPv4/TCP or
//! IPv4/UDP packets into two valid IPv4 fragments with recomputed checksums.
//! Every unsupported or too-short packet falls back to fail-open Direct.

use adpi_packet::{
    client_hello_info, extract_http_host, fragment_tcp_segment, fragment_udp_datagram,
    valid_fragment_bytes, valid_tcp_fragment_bytes, PacketView,
};

use crate::plan::{self, has_control_flags, TransformPlan};
use crate::tls_record_split::client_hello_record;
use crate::ProfileError;

/// Checked parameters for opt-in IPv4 fragmentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpFragProfile {
    pos_tcp: Option<usize>,
    pos_udp: Option<usize>,
    disorder: bool,
}

impl IpFragProfile {
    /// Default TCP fragment split offset in bytes (20-byte header + 12 bytes).
    pub const DEFAULT_POS_TCP: usize = 32;

    /// Common UDP payload split offset: 8 bytes.
    pub const UDP_POS_8: usize = 8;

    /// Common UDP payload split offset: 16 bytes.
    pub const UDP_POS_16: usize = 16;

    /// Creates a validated IPv4 fragmentation profile.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::InvalidIpFrag`] when both `pos_tcp` and `pos_udp`
    /// are `None` or either specified offset is invalid.
    pub fn new(
        pos_tcp: Option<usize>,
        pos_udp: Option<usize>,
        disorder: bool,
    ) -> Result<Self, ProfileError> {
        if pos_tcp.is_none() && pos_udp.is_none() {
            return Err(ProfileError::InvalidIpFrag);
        }
        if let Some(pos) = pos_tcp {
            if !valid_tcp_fragment_bytes(pos) {
                return Err(ProfileError::InvalidIpFrag);
            }
        }
        if let Some(pos) = pos_udp {
            if !valid_fragment_bytes(pos) {
                return Err(ProfileError::InvalidIpFrag);
            }
        }
        Ok(Self {
            pos_tcp,
            pos_udp,
            disorder,
        })
    }

    /// Returns the configured TCP fragment split offset, if enabled.
    #[must_use]
    pub const fn pos_tcp(&self) -> Option<usize> {
        self.pos_tcp
    }

    /// Returns the configured UDP payload fragment split offset, if enabled.
    #[must_use]
    pub const fn pos_udp(&self) -> Option<usize> {
        self.pos_udp
    }

    /// Returns true when the second fragment is emitted before the first.
    #[must_use]
    pub const fn disorder(&self) -> bool {
        self.disorder
    }

    /// Fragments a TCP or UDP packet when it matches the profile; otherwise
    /// returns a fail-open Direct plan.
    #[must_use]
    pub fn apply(&self, packet: &PacketView<'_>) -> TransformPlan {
        let pair = if let Some(tcp) = packet.tcp() {
            let Some(pos) = self.pos_tcp else {
                return TransformPlan::direct_view(packet);
            };
            if has_control_flags(tcp.header.flags) || tcp.payload.is_empty() {
                return TransformPlan::direct_view(packet);
            }
            let is_client_hello =
                client_hello_info(tcp.payload).is_ok() || client_hello_record(packet).is_some();
            let is_http_head = extract_http_host(tcp.payload).is_ok();
            if !is_client_hello && !is_http_head {
                return TransformPlan::direct_view(packet);
            }
            fragment_tcp_segment(packet.bytes(), pos)
        } else if packet.udp().is_some() {
            let Some(pos) = self.pos_udp else {
                return TransformPlan::direct_view(packet);
            };
            fragment_udp_datagram(packet.bytes(), pos)
        } else {
            None
        };

        let Some(pair) = pair else {
            return TransformPlan::direct_view(packet);
        };
        let address = *packet.addr();
        let [first, second] = pair.into_packets(self.disorder);
        TransformPlan {
            original: adpi_model::PacketRecord::new(packet.bytes(), address),
            outputs: vec![
                plan::rewritten(first, address),
                plan::rewritten(second, address),
            ],
            fake_packets: Vec::new(),
            seq_delta: 0,
        }
    }
}
