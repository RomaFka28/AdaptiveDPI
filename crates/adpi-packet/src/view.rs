//! Zero-copy view over one captured IPv4 or IPv6 packet.
//!
//! A view borrows the captured bytes and copies the small capture metadata
//! struct; parsing never allocates. A failure means the caller must forward the
//! original packet.

use adpi_model::{FlowKey, PacketAddr, Protocol};

use crate::ip::{parse_ip, IpHeader, Ipv4Header, Ipv6Header, IPPROTO_TCP, IPPROTO_UDP};
use crate::tcp::{mss_option, parse_tcp, TcpSegment, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN};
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
            Self::Unsupported => "packet is outside the IPv4/IPv6 TCP/UDP scope",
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

/// Borrowed view over a captured IPv4 or IPv6 packet.
///
/// The view exposes the IP fields, the transport header and the payload
/// without copying packet bytes; only the small `PacketAddr` metadata struct is
/// copied. `len` reports the declared IP length, which can be smaller than the
/// captured slice when a capture adds padding.
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    bytes: &'a [u8],
    addr: PacketAddr,
    ip: IpHeader,
    transport: TransportView<'a>,
}

impl<'a> PacketView<'a> {
    /// Parses `bytes` and attaches the capture metadata.
    ///
    /// Non-fragmented IPv4 and IPv6 TCP/UDP packets are accepted; fragments,
    /// ESP/AH, contradictory address-family metadata, and other protocols are
    /// reported as `ParseError::Unsupported`. Input that ends before a
    /// declared length is `Truncated`, and header fields that contradict each
    /// other are `Malformed`. In every case the caller keeps the original bytes
    /// and can forward them unchanged.
    ///
    /// The view borrows `bytes` for as long as it lives. Drop the view before
    /// rewriting the same packet in place (for example with
    /// `fix_ipv4_checksum` or `fix_tcp_checksum`): the borrow checker enforces
    /// the ordering, and mutating behind a live view would invalidate the
    /// header and payload slices it exposes.
    pub fn parse(bytes: &'a [u8], addr: &PacketAddr) -> Result<Self, ParseError> {
        let (ip, segment) = parse_ip(bytes)?;
        if addr.ipv6 != ip.is_ipv6() {
            return Err(ParseError::Unsupported);
        }

        let transport = match ip.protocol() {
            IPPROTO_TCP => TransportView::Tcp(parse_tcp(segment)?),
            IPPROTO_UDP => TransportView::Udp(parse_udp(segment)?),
            _ => return Err(ParseError::Unsupported),
        };

        Ok(Self {
            bytes,
            addr: *addr,
            ip,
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

    /// Returns the decoded IP header (IPv4 or IPv6).
    #[must_use]
    pub const fn ip(&self) -> &IpHeader {
        &self.ip
    }

    /// Returns the decoded IPv4 header, or `None` for IPv6 packets.
    #[must_use]
    pub const fn ipv4(&self) -> Option<&Ipv4Header> {
        self.ip.ipv4()
    }

    /// Returns the decoded IPv6 header, or `None` for IPv4 packets.
    #[must_use]
    pub const fn ipv6(&self) -> Option<&Ipv6Header> {
        self.ip.ipv6()
    }

    /// Returns true when the packet is IPv6.
    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        self.ip.is_ipv6()
    }

    /// Returns the IP TTL (IPv4) or hop limit (IPv6).
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        self.ip.ttl()
    }

    /// Returns the IP header length in bytes (including IPv4 options or IPv6 extension headers).
    #[must_use]
    pub const fn ip_header_len(&self) -> usize {
        self.ip.header_len()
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

    /// Returns the MSS announced by a SYN or SYN-ACK, when present.
    ///
    /// The value comes from the TCP option area (kind 2, length 4). Segments
    /// without SYN and malformed option areas return None, so the caller keeps
    /// its default instead of trusting a broken header. The method is pure and
    /// cannot panic.
    #[must_use]
    pub fn tcp_mss(&self) -> Option<u16> {
        let tcp = self.tcp()?;
        if tcp.header.flags & TCP_FLAG_SYN == 0 {
            return None;
        }
        let options_start = self.ip.header_len().checked_add(TCP_MIN_HEADER_LEN)?;
        let options_end = self
            .ip
            .header_len()
            .checked_add(usize::from(tcp.header.header_len))?;
        mss_option(self.bytes.get(options_start..options_end)?)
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
    ///
    /// A parsed view never declares zero bytes, because parsing rejects a
    /// total length shorter than the IPv4 header, so there is no empty state
    /// and no `is_empty` companion.
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ip.total_len()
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

        FlowKey::new(self.ip.src(), self.ip.dst(), src_port, dst_port, protocol)
    }
}

/// Extracts the TCP payload from a raw IPv4 or IPv6 packet.
///
/// Returns `Unsupported` for UDP and other protocols so the caller can treat
/// the packet as excluded instead of misreading it as TCP.
pub fn extract_tcp_payload(bytes: &[u8]) -> Result<&[u8], ParseError> {
    let (ip, segment) = parse_ip(bytes)?;
    if ip.protocol() != IPPROTO_TCP {
        return Err(ParseError::Unsupported);
    }
    Ok(parse_tcp(segment)?.payload)
}
