//! Opt-in `syndata` strategy: attaches a decoy payload to pure client `SYN` packets.
//!
//! Some stateful/stateless DPI appliances skip inspecting the first real data
//! segment after seeing unexpected payload on the initial `SYN`. The profile
//! only transforms a clean client `SYN` (no `ACK`/`FIN`/`RST`, empty payload,
//! non-impostor) and preserves TTL, sequence number, flags, and all TCP options.
//! Any unsupported packet, oversized frame, or rebuild error falls back to
//! fail-open Direct.

use adpi_model::DomainName;
use adpi_packet::{PacketView, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN};

use crate::plan::{self, TransformPlan};
use crate::ProfileError;

/// Decoy payload mode for [`SynDataProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SynDataPayload {
    /// Minimal TLS ClientHello advertising the configured decoy SNI.
    TlsClientHello(DomainName),
    /// Fixed-length zero-filled payload.
    Zero(usize),
}

/// Checked parameters for the opt-in `syndata` strategy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynDataProfile {
    payload_mode: SynDataPayload,
    max_mtu: usize,
}

impl SynDataProfile {
    /// Default length of a zero-filled decoy payload.
    pub const DEFAULT_ZERO_LEN: usize = 16;

    /// Maximum decoy payload length accepted by the profile.
    pub const MAX_PAYLOAD_LEN: usize = 1_200;

    /// Default maximum IPv4 frame size (headers + decoy payload).
    pub const DEFAULT_MAX_MTU: usize = 1_460;

    /// Minimum accepted `max_mtu` (RFC 791 IPv4 minimum MTU).
    pub const MIN_MAX_MTU: usize = 68;

    /// Creates a profile sending a minimal TLS ClientHello with `fake_host` SNI.
    #[must_use]
    pub fn tls_client_hello(fake_host: DomainName) -> Self {
        Self {
            payload_mode: SynDataPayload::TlsClientHello(fake_host),
            max_mtu: Self::DEFAULT_MAX_MTU,
        }
    }

    /// Creates a profile sending `len` zero bytes on a pure client `SYN`.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::InvalidSynData`] when `len` is zero or exceeds
    /// [`Self::MAX_PAYLOAD_LEN`].
    pub fn zero(len: usize) -> Result<Self, ProfileError> {
        if len == 0 || len > Self::MAX_PAYLOAD_LEN {
            return Err(ProfileError::InvalidSynData);
        }
        Ok(Self {
            payload_mode: SynDataPayload::Zero(len),
            max_mtu: Self::DEFAULT_MAX_MTU,
        })
    }

    /// Overrides the maximum IPv4 packet length allowed after adding decoy data.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::InvalidSynData`] when `max_mtu` is outside
    /// `MIN_MAX_MTU..=u16::MAX`.
    pub fn with_max_mtu(mut self, max_mtu: usize) -> Result<Self, ProfileError> {
        if !(Self::MIN_MAX_MTU..=usize::from(u16::MAX)).contains(&max_mtu) {
            return Err(ProfileError::InvalidSynData);
        }
        self.max_mtu = max_mtu;
        Ok(self)
    }

    /// Returns the configured decoy payload mode.
    #[must_use]
    pub const fn payload_mode(&self) -> &SynDataPayload {
        &self.payload_mode
    }

    /// Returns the maximum IPv4 packet length allowed by this profile.
    #[must_use]
    pub const fn max_mtu(&self) -> usize {
        self.max_mtu
    }

    /// Attaches decoy payload to a pure client `SYN`; otherwise returns a
    /// fail-open Direct plan.
    #[must_use]
    pub fn apply(&self, packet: &PacketView<'_>) -> TransformPlan {
        if packet.addr().impostor {
            return TransformPlan::direct_view(packet);
        }
        let Some(tcp) = packet.tcp() else {
            return TransformPlan::direct_view(packet);
        };
        let relevant_flags =
            tcp.header.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST);
        if relevant_flags != TCP_FLAG_SYN || !tcp.payload.is_empty() {
            return TransformPlan::direct_view(packet);
        }
        let Some(decoy) = self.build_payload(packet) else {
            return TransformPlan::direct_view(packet);
        };
        if decoy.is_empty() || decoy.len() > Self::MAX_PAYLOAD_LEN {
            return TransformPlan::direct_view(packet);
        }
        let total_len = packet
            .ip_header_len()
            .saturating_add(usize::from(tcp.header.header_len))
            .saturating_add(decoy.len());
        if total_len > self.max_mtu || total_len > usize::from(u16::MAX) {
            return TransformPlan::direct_view(packet);
        }
        let Some(rebuilt) =
            plan::rebuild_tcp(packet, tcp.header.seq, tcp.header.flags, &decoy, None)
        else {
            return TransformPlan::direct_view(packet);
        };
        let address = *packet.addr();
        TransformPlan {
            original: adpi_model::PacketRecord::new(packet.bytes(), address),
            outputs: vec![plan::rewritten(rebuilt, address)],
            fake_packets: Vec::new(),
            seq_delta: 0,
        }
    }

    fn build_payload(&self, packet: &PacketView<'_>) -> Option<Vec<u8>> {
        match &self.payload_mode {
            SynDataPayload::TlsClientHello(host) => {
                crate::fake_tls::build_client_hello(host, deterministic_random(packet), &[])
            }
            SynDataPayload::Zero(len) => Some(vec![0u8; *len]),
        }
    }
}

/// Deterministic 32-byte TLS random derived from packet flow fields.
fn deterministic_random(packet: &PacketView<'_>) -> [u8; 32] {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    match packet.ip() {
        adpi_packet::IpHeader::V4(ipv4) => {
            for byte in ipv4.src.octets().iter().chain(ipv4.dst.octets().iter()) {
                state ^= u64::from(*byte);
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        adpi_packet::IpHeader::V6(ipv6) => {
            for byte in ipv6.src.octets().iter().chain(ipv6.dst.octets().iter()) {
                state ^= u64::from(*byte);
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }
    if let Some(tcp) = packet.tcp() {
        for byte in tcp
            .header
            .src_port
            .to_be_bytes()
            .iter()
            .chain(tcp.header.dst_port.to_be_bytes().iter())
            .chain(tcp.header.seq.to_be_bytes().iter())
        {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let mut random = [0u8; 32];
    for chunk in random.as_chunks_mut::<8>().0 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    random
}

#[cfg(test)]
mod tests {
    use adpi_model::{DomainName, PacketAddr};
    use adpi_packet::{
        client_hello_info, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum, tcp_checksum,
        PacketView, IPPROTO_TCP, IPPROTO_UDP, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST,
        TCP_FLAG_SYN,
    };

    use super::{SynDataPayload, SynDataProfile};
    use crate::ProfileError;

    fn syn_packet_with_options(flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + options.len();
        let total_len = 20 + tcp_len + payload.len();
        let mut bytes = vec![0u8; total_len];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(total_len).expect("len").to_be_bytes());
        bytes[8] = 64;
        bytes[9] = IPPROTO_TCP;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[1, 1, 1, 1]);

        bytes[20..22].copy_from_slice(&50_000u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&443u16.to_be_bytes());
        bytes[24..28].copy_from_slice(&1_000u32.to_be_bytes());
        bytes[32] = u8::try_from(tcp_len / 4).expect("words") << 4;
        bytes[33] = flags;
        bytes[34..36].copy_from_slice(&65_535u16.to_be_bytes());
        bytes[40..40 + options.len()].copy_from_slice(options);
        bytes[40 + options.len()..].copy_from_slice(payload);
        fix_ipv4_checksum(&mut bytes).expect("ipv4");
        fix_tcp_checksum(&mut bytes).expect("tcp");
        bytes
    }

    fn syn_packet(flags: u8, payload: &[u8]) -> Vec<u8> {
        syn_packet_with_options(flags, &[], payload)
    }

    fn syn_with_mss_option() -> Vec<u8> {
        syn_packet_with_options(TCP_FLAG_SYN, &[0x02, 0x04, 0x05, 0xb4], &[])
    }

    fn udp_packet(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut bytes = vec![0u8; total_len];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(total_len).expect("len").to_be_bytes());
        bytes[8] = 64;
        bytes[9] = IPPROTO_UDP;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[1, 1, 1, 1]);
        bytes[20..22].copy_from_slice(&50_000u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&443u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp len").to_be_bytes());
        bytes[28..].copy_from_slice(payload);
        let csum = ipv4_header_checksum(&bytes).expect("ipv4 csum");
        bytes[10..12].copy_from_slice(&csum.to_be_bytes());
        bytes
    }

    #[test]
    fn attaches_tls_client_hello_to_pure_syn_and_preserves_headers_and_options() {
        let host = DomainName::parse("www.google.com").expect("host");
        let profile = SynDataProfile::tls_client_hello(host.clone());
        let raw = syn_with_mss_option();
        let addr = PacketAddr::outbound();
        let view = PacketView::parse(&raw, &addr).expect("parse syn");

        let plan = profile.apply(&view);
        assert!(!plan.is_fail_open());
        assert!(plan.fake_packets.is_empty());
        assert_eq!(plan.seq_delta, 0);
        assert_eq!(plan.outputs.len(), 1);

        let out = &plan.outputs[0];
        assert!(!out.address.impostor);
        let out_view = PacketView::parse(&out.bytes, &out.address).expect("parse rebuilt");
        let ip_len = out_view.ip_header_len();
        assert_eq!(
            u16::from_be_bytes([out.bytes[10], out.bytes[11]]),
            ipv4_header_checksum(&out.bytes).expect("ipv4 csum")
        );
        assert_eq!(
            u16::from_be_bytes([out.bytes[ip_len + 16], out.bytes[ip_len + 17]]),
            tcp_checksum(&out.bytes).expect("tcp csum")
        );
        assert_eq!(out_view.ttl(), 64);
        let tcp = out_view.tcp().expect("tcp");
        assert_eq!(tcp.header.seq, 1_000);
        assert_eq!(tcp.header.flags, TCP_FLAG_SYN);
        assert_eq!(out_view.tcp_mss(), Some(1460));
        let info = client_hello_info(tcp.payload).expect("valid decoy ClientHello");
        let sni = &tcp.payload[info.host_name_offset..info.host_name_offset + info.host_name_len];
        assert_eq!(sni, host.as_str().as_bytes());
    }

    #[test]
    fn attaches_zero_payload_to_pure_syn() {
        let profile = SynDataProfile::zero(16).expect("zero profile");
        assert_eq!(profile.payload_mode(), &SynDataPayload::Zero(16));
        assert_eq!(profile.max_mtu(), SynDataProfile::DEFAULT_MAX_MTU);

        let raw = syn_packet(TCP_FLAG_SYN, &[]);
        let addr = PacketAddr::outbound();
        let view = PacketView::parse(&raw, &addr).expect("parse syn");
        let plan = profile.apply(&view);
        assert!(!plan.is_fail_open());
        let out = &plan.outputs[0];
        let out_view = PacketView::parse(&out.bytes, &out.address).expect("parse out");
        let ip_len = out_view.ip_header_len();
        assert_eq!(
            u16::from_be_bytes([out.bytes[10], out.bytes[11]]),
            ipv4_header_checksum(&out.bytes).expect("ipv4 csum")
        );
        assert_eq!(
            u16::from_be_bytes([out.bytes[ip_len + 16], out.bytes[ip_len + 17]]),
            tcp_checksum(&out.bytes).expect("tcp csum")
        );
        assert_eq!(out_view.tcp().expect("tcp").payload, &[0u8; 16]);
    }

    #[test]
    fn fails_open_for_non_pure_syn_tfo_udp_impostor_and_mtu() {
        let host = DomainName::parse("www.google.com").expect("host");
        let profile = SynDataProfile::tls_client_hello(host);
        let addr = PacketAddr::outbound();

        // SYN-ACK, ACK, FIN, RST, and SYN+data (TFO)
        for (flags, payload) in [
            (TCP_FLAG_SYN | TCP_FLAG_ACK, &[][..]),
            (TCP_FLAG_ACK, &[][..]),
            (TCP_FLAG_SYN | TCP_FLAG_FIN, &[][..]),
            (TCP_FLAG_SYN | TCP_FLAG_RST, &[][..]),
            (TCP_FLAG_SYN, b"tfo-data".as_slice()),
        ] {
            let raw = syn_packet(flags, payload);
            let view = PacketView::parse(&raw, &addr).expect("parse");
            assert!(profile.apply(&view).is_fail_open(), "flags={flags:#x}");
        }

        // Impostor
        let raw = syn_packet(TCP_FLAG_SYN, &[]);
        let impostor_addr = addr.with_impostor(true);
        let impostor_view = PacketView::parse(&raw, &impostor_addr).expect("parse impostor");
        assert!(profile.apply(&impostor_view).is_fail_open());

        // UDP
        let udp = udp_packet(b"hello");
        let udp_view = PacketView::parse(&udp, &addr).expect("parse udp");
        assert!(profile.apply(&udp_view).is_fail_open());

        // MTU too small
        let small = SynDataProfile::zero(32)
            .expect("zero")
            .with_max_mtu(68)
            .expect("mtu");
        let view = PacketView::parse(&raw, &addr).expect("parse");
        assert!(small.apply(&view).is_fail_open());
    }

    #[test]
    fn rejects_invalid_zero_len_and_max_mtu() {
        assert_eq!(SynDataProfile::zero(0), Err(ProfileError::InvalidSynData));
        assert_eq!(
            SynDataProfile::zero(SynDataProfile::MAX_PAYLOAD_LEN + 1),
            Err(ProfileError::InvalidSynData)
        );
        let base = SynDataProfile::zero(16).expect("zero");
        assert_eq!(
            base.clone().with_max_mtu(SynDataProfile::MIN_MAX_MTU - 1),
            Err(ProfileError::InvalidSynData)
        );
        assert_eq!(
            base.with_max_mtu(usize::from(u16::MAX) + 1),
            Err(ProfileError::InvalidSynData)
        );
    }
}
