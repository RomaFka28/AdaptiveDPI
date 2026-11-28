//! Zero-copy view over one captured IPv4 packet.
//!
//! A view borrows the captured bytes and copies the small capture metadata
//! struct; parsing never allocates. A failure means the caller must forward the
//! original packet.

use std::net::IpAddr;

use adpi_model::{FlowKey, PacketAddr, PacketRecord, Protocol};

use crate::ip::{parse_ipv4, Ipv4Header, IPPROTO_TCP, IPPROTO_UDP};
use crate::tcp::{parse_tcp, TcpSegment};
use crate::udp::{parse_udp, UdpDatagram};

/// Reason a captured packet could not be viewed.
///
/// Every variant means the same thing for the pipeline: reinject the original
/// bytes and metadata unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The packet ended before a declared header or payload length.
    Truncated,
    /// The packet is valid IP but outside the MVP: IPv6, a fragment, or a
    /// protocol other than TCP and UDP.
    Unsupported,
    /// Header fields contradict each other.
    Malformed,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::Truncated => "packet is shorter than its declared lengths",
            Self::Unsupported => "packet is outside the IPv4 TCP/UDP scope",
            Self::Malformed => "packet header fields contradict each other",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ParseError {}

/// Parsed transport payload of a packet view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportView<'a> {
    /// A TCP segment.
    Tcp(TcpSegment<'a>),
    /// A UDP datagram, parsed for exclusion only.
    Udp(UdpDatagram<'a>),
}

/// Borrowed view over a captured IPv4 packet.
///
/// The view exposes the IPv4 fields, the transport header and the payload
/// without copying packet bytes; only the small `PacketAddr` metadata struct is
/// copied. `len` reports the declared IP length, which can be smaller than the
/// captured slice when a capture adds padding.
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    bytes: &'a [u8],
    addr: PacketAddr,
    ipv4: Ipv4Header,
    transport: TransportView<'a>,
}

impl<'a> PacketView<'a> {
    /// Parses `bytes` and attaches the capture metadata.
    ///
    /// Only IPv4 TCP and IPv4 UDP packets that are not fragments are accepted.
    /// Everything else is reported as a `ParseError` so the caller can revoke
    /// the decision and keep the packet on its original path.
    pub fn parse(bytes: &'a [u8], addr: &PacketAddr) -> Result<Self, ParseError> {
        let (ipv4, segment) = parse_ipv4(bytes)?;
        let transport = match ipv4.protocol {
            IPPROTO_TCP => TransportView::Tcp(parse_tcp(segment)?),
            IPPROTO_UDP => TransportView::Udp(parse_udp(segment)?),
            _ => return Err(ParseError::Unsupported),
        };

        Ok(Self {
            bytes,
            addr: *addr,
            ipv4,
            transport,
        })
    }

    /// Returns the captured bytes exactly as received.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the capture metadata attached to the packet.
    #[must_use]
    pub const fn addr(&self) -> &PacketAddr {
        &self.addr
    }

    /// Returns the decoded IPv4 header.
    #[must_use]
    pub const fn ipv4(&self) -> &Ipv4Header {
        &self.ipv4
    }

    /// Returns the decoded transport payload.
    #[must_use]
    pub const fn transport(&self) -> &TransportView<'a> {
        &self.transport
    }

    /// Returns the TCP segment, or None for UDP packets.
    #[must_use]
    pub const fn tcp(&self) -> Option<&TcpSegment<'a>> {
        match &self.transport {
            TransportView::Tcp(segment) => Some(segment),
            TransportView::Udp(_) => None,
        }
    }

    /// Returns the UDP datagram, or None for TCP packets.
    #[must_use]
    pub const fn udp(&self) -> Option<&UdpDatagram<'a>> {
        match &self.transport {
            TransportView::Udp(datagram) => Some(datagram),
            TransportView::Tcp(_) => None,
        }
    }

    /// Returns true when the packet carries a TCP segment.
    #[must_use]
    pub const fn is_tcp(&self) -> bool {
        matches!(self.transport, TransportView::Tcp(_))
    }

    /// Returns the TCP payload when the packet is TCP.
    #[must_use]
    pub const fn tcp_payload(&self) -> Option<&'a [u8]> {
        match &self.transport {
            TransportView::Tcp(segment) => Some(segment.payload),
            TransportView::Udp(_) => None,
        }
    }

    /// Returns the transport payload, TCP or UDP.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        match &self.transport {
            TransportView::Tcp(segment) => segment.payload,
            TransportView::Udp(datagram) => datagram.payload,
        }
    }

    /// Returns the declared IP packet length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ipv4.total_len as usize
    }

    /// Returns true when the packet declares no bytes.
    ///
    /// Real IPv4 packets are never empty; the method exists to satisfy the
    /// `len` convention.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ipv4.total_len == 0
    }

    /// Returns the five-tuple identity of the packet.
    #[must_use]
    pub fn flow_key(&self) -> FlowKey {
        let (src_port, dst_port, protocol) = match &self.transport {
            TransportView::Tcp(segment) => (
                segment.header.src_port,
                segment.header.dst_port,
                Protocol::Tcp,
            ),
            TransportView::Udp(datagram) => (
                datagram.header.src_port,
                datagram.header.dst_port,
                Protocol::Udp,
            ),
        };

        FlowKey::new(
            IpAddr::V4(self.ipv4.src),
            IpAddr::V4(self.ipv4.dst),
            src_port,
            dst_port,
            protocol,
        )
    }
}

/// Parses a captured packet for classification, borrowing it exclusively.
///
/// Classification runs before policy and transformation, so a later stage may
/// rewrite the packet in place; the exclusive borrow keeps that option open
/// while this function itself only reads. When parsing fails the record is
/// left untouched and the caller must forward it as captured (fail-open).
pub fn parse_for_classification<'a>(
    packet: &'a mut PacketRecord,
) -> Result<PacketView<'a>, ParseError> {
    PacketView::parse(&packet.bytes, &packet.addr)
}

/// Extracts the TCP payload from a raw IPv4 packet.
///
/// Returns `Unsupported` for UDP and other protocols so the caller can treat
/// the packet as excluded instead of misreading it as TCP.
pub fn extract_tcp_payload(bytes: &[u8]) -> Result<&[u8], ParseError> {
    let (ipv4, segment) = parse_ipv4(bytes)?;
    if ipv4.protocol != IPPROTO_TCP {
        return Err(ParseError::Unsupported);
    }
    Ok(parse_tcp(segment)?.payload)
}
