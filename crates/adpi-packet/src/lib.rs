//! Zero-copy parsing of captured IPv4 packets and checksum repair.
//!
//! The MVP only mutates IPv4 TCP packets, so this crate is deliberately
//! narrow: it parses IPv4 with TCP or UDP. The zero-copy packet view never
//! allocates; the opt-in QUIC Initial parser (`quic`) decrypts and allocates,
//! but it only runs on captured UDP/443 traffic. The opt-in `ipfrag` builder
//! allocates only for the two fragments of one already captured datagram and
//! never edits the captured bytes.
//! `ParseError::Unsupported` means IPv6, a fragment, or a protocol other than
//! TCP and UDP; `ParseError::Truncated` means the bytes ended before a
//! declared length, and `ParseError::Malformed` means header fields contradict
//! each other. The mutating checksum repair API (`fix_ipv4_checksum`,
//! `fix_tcp_checksum`) is IPv4 TCP only; pure helpers like
//! `ipv4_header_checksum` accept any IPv4 packet.
//!
//! Captured packets are untrusted input. Every failure is reported as a
//! `ParseError` so callers can reinject the original bytes unchanged
//! (fail-open) instead of dropping traffic.

#![forbid(unsafe_code)]

pub mod checksum;
pub mod dns;
pub mod hash;
pub mod http;
pub mod icmp;
pub mod ip;
pub mod ipfrag;
pub mod quic;
pub mod quic_crypto;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod view;

pub use checksum::{
    checksum16, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, ipv6_tcp_checksum,
    ipv6_udp_checksum, sum16, tcp_checksum,
};
pub use dns::{
    build_a_response, parse_a_response, parse_query, DnsQuery, DNS_CLASS_IN, DNS_HEADER_LEN,
    DNS_MAX_NAME_LEN, DNS_MAX_POINTER_HOPS, DNS_TYPE_A,
};
pub use hash::fnv1a64;
pub use http::{extract_http_host, HttpError};
pub use icmp::{
    build_icmp_port_unreachable, ICMP_CODE_PORT_UNREACHABLE, ICMP_HEADER_LEN,
    ICMP_TYPE_DEST_UNREACHABLE, IPPROTO_ICMP,
};
pub use ip::{
    IpHeader, Ipv4Header, Ipv6Header, IPPROTO_AH, IPPROTO_DSTOPT, IPPROTO_ESP, IPPROTO_FRAGMENT,
    IPPROTO_HOPOPT, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN,
    IPV6_HEADER_LEN,
};
pub use ipfrag::{
    fragment_tcp_segment, fragment_udp_datagram, valid_fragment_bytes, valid_tcp_fragment_bytes,
    Ipv4FragmentPair, IPV4_FRAGMENT_MAX_BYTES, IPV4_FRAGMENT_MIN_BYTES,
    IPV4_TCP_FRAGMENT_MIN_BYTES,
};
pub use quic::{
    is_quic_initial_header, parse_quic_initial, QuicError, QuicInitial,
    QUIC_INITIAL_MIN_DATAGRAM_LEN, QUIC_VERSION_1, QUIC_VERSION_2,
};
pub use tcp::{
    rewrite_tcp_timestamp, tcp_timestamp_option, TcpHeader, TcpSegment, TcpTimestamp, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_FLAG_URG, TCP_MIN_HEADER_LEN,
    TCP_OPTION_TIMESTAMP,
};
pub use tls::{
    client_hello_info, extract_sni, extract_sni_from_handshake, ClientHelloInfo, TlsError,
    TLS_CONTENT_TYPE_HANDSHAKE,
};
pub use udp::{
    pad_udp_datagram, UdpDatagram, UdpHeader, DEFAULT_IPV4_MTU, UDP_MIN_HEADER_LEN,
    UDP_PADDING_MAX, UDP_PADDING_MIN,
};
pub use view::{extract_tcp_payload, PacketView, ParseError, TransportView};
