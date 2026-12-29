//! HostFakeSplit strategy: splits a TLS ClientHello around the SNI hostname
//! and interleaves one or two fake-host decoy segments covering the exact
//! `[host_start..host_end)` span.
//!
//! Wire order in `plan.outputs`:
//! - `altorder == 0`: `[prefix, fake1, real_host_parts (reversed if disorder_after), fake2?, suffix]`
//! - `altorder == 1`: `[prefix, real_host_parts (reversed if disorder_after), fake1, fake2?, suffix]`
//!
//! Real segments use [`OutPacketKind::Rewritten`] (`impostor = false`) and
//! cover `[0..payload.len())` with zero gaps. Fake host segments use
//! [`OutPacketKind::Fake`] (`impostor = true`) at `seq + host_start` with
//! length `host_len`. Only the real `suffix` segment preserves `TCP_FLAG_PSH`.

use adpi_model::DomainName;
use adpi_packet::{
    client_hello_info, fnv1a64, PacketView, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_MIN_HEADER_LEN,
};

use crate::fake_tls::{AutoTtl, FakeTlsProfile};
use crate::plan::{self, TcpOverrides, TransformPlan};
use crate::split_position::TlsSplitPosition;
use crate::tls_record_split::client_hello_record;
use crate::{ApplyContext, ProfileError};

/// TCP option kind: end of option list.
const TCP_OPTION_EOL: u8 = 0;
/// TCP option kind: no operation / padding.
const TCP_OPTION_NOP: u8 = 1;
/// TCP option kind: MD5 signature (RFC 2385).
const TCP_OPTION_MD5: u8 = 19;
/// Maximum TCP option area length in bytes.
const MAX_TCP_OPTIONS_LEN: usize = 40;

/// Validated parameters for [`HostFakeSplitProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFakeSplitOptions {
    /// Decoy hostname used to fill fake host segments.
    pub fake_host: DomainName,
    /// Static TTL for fake host segments (`1..=FakeTlsProfile::MAX_TTL`).
    pub ttl: u8,
    /// Optional adaptive TTL configuration derived from estimated hop distance.
    pub auto_ttl: Option<AutoTtl>,
    /// Optional semantic position strictly inside `(host_start, host_end)` to
    /// split the real hostname into two segments.
    pub midhost: Option<TlsSplitPosition>,
    /// Reverse real host segments when `midhost` produces two parts.
    pub disorder_after: bool,
    /// Wire interleaving order: `0` puts `fake1` before real host parts,
    /// `1` puts real host parts before `fake1`.
    pub altorder: u8,
    /// Omit the second fake host segment (`fake2`) when `true`.
    pub nofake2: bool,
    /// Corrupt the TCP checksum of fake host segments.
    pub badsum: bool,
    /// Append a TCP MD5 signature option (kind 19) to fake host segments.
    pub tcp_md5: bool,
    /// Zero the IPv4 Identification field on fake host segments.
    pub ip_id_zero: bool,
    /// Signed offset applied to the TCP ACK number of fake host segments
    /// (`|ack_offset| <= FakeTlsProfile::MAX_ACK_OFFSET`).
    pub ack_offset: i32,
}

/// Validated `hostfakesplit` strategy profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFakeSplitProfile {
    fake_host: DomainName,
    ttl: u8,
    auto_ttl: Option<AutoTtl>,
    midhost: Option<TlsSplitPosition>,
    disorder_after: bool,
    altorder: u8,
    nofake2: bool,
    badsum: bool,
    tcp_md5: bool,
    ip_id_zero: bool,
    ack_offset: i32,
}

impl HostFakeSplitProfile {
    /// Creates a validated [`HostFakeSplitProfile`].
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::ZeroTtl`], [`ProfileError::TtlTooLarge`],
    /// [`ProfileError::InvalidAutoTtl`], [`ProfileError::AckOffsetTooLarge`],
    /// or [`ProfileError::InvalidHostFakeSplit`] when any field is out of
    /// bounds.
    pub fn new(options: HostFakeSplitOptions) -> Result<Self, ProfileError> {
        if options.ttl == 0 {
            return Err(ProfileError::ZeroTtl);
        }
        if options.ttl > FakeTlsProfile::MAX_TTL {
            return Err(ProfileError::TtlTooLarge);
        }
        if options.altorder > 1 {
            return Err(ProfileError::InvalidHostFakeSplit);
        }
        if options.ack_offset.unsigned_abs() > FakeTlsProfile::MAX_ACK_OFFSET {
            return Err(ProfileError::AckOffsetTooLarge);
        }
        if let Some(cfg) = options.auto_ttl {
            if cfg.delta == 0
                || cfg.delta > FakeTlsProfile::MAX_AUTO_TTL_DELTA
                || cfg.min == 0
                || cfg.min > 16
                || cfg.max == 0
                || cfg.max > FakeTlsProfile::MAX_AUTO_TTL
                || cfg.min > cfg.max
            {
                return Err(ProfileError::InvalidAutoTtl);
            }
        }
        Ok(Self {
            fake_host: options.fake_host,
            ttl: options.ttl,
            auto_ttl: options.auto_ttl,
            midhost: options.midhost,
            disorder_after: options.disorder_after,
            altorder: options.altorder,
            nofake2: options.nofake2,
            badsum: options.badsum,
            tcp_md5: options.tcp_md5,
            ip_id_zero: options.ip_id_zero,
            ack_offset: options.ack_offset,
        })
    }

    /// Returns the decoy hostname.
    #[must_use]
    pub const fn fake_host(&self) -> &DomainName {
        &self.fake_host
    }

    /// Returns the static fake TTL.
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        self.ttl
    }

    /// Returns the optional adaptive TTL configuration.
    #[must_use]
    pub const fn auto_ttl(&self) -> Option<AutoTtl> {
        self.auto_ttl
    }

    /// Returns the optional `midhost` split position.
    #[must_use]
    pub const fn midhost(&self) -> Option<TlsSplitPosition> {
        self.midhost
    }

    /// Returns whether real host parts are sent in reverse order.
    #[must_use]
    pub const fn disorder_after(&self) -> bool {
        self.disorder_after
    }

    /// Returns the wire interleaving order (`0` or `1`).
    #[must_use]
    pub const fn altorder(&self) -> u8 {
        self.altorder
    }

    /// Returns whether `fake2` is omitted.
    #[must_use]
    pub const fn nofake2(&self) -> bool {
        self.nofake2
    }

    /// Returns whether fake TCP checksums are corrupted.
    #[must_use]
    pub const fn badsum(&self) -> bool {
        self.badsum
    }

    /// Returns whether fake segments carry a TCP MD5 signature option.
    #[must_use]
    pub const fn tcp_md5(&self) -> bool {
        self.tcp_md5
    }

    /// Returns whether IPv4 Identification is zeroed on fake segments.
    #[must_use]
    pub const fn ip_id_zero(&self) -> bool {
        self.ip_id_zero
    }

    /// Returns the signed ACK offset applied to fake segments.
    #[must_use]
    pub const fn ack_offset(&self) -> i32 {
        self.ack_offset
    }

    fn resolve_ttl(&self, ctx: ApplyContext) -> u8 {
        match (self.auto_ttl, ctx.server_hops) {
            (Some(cfg), Some(h)) if h > 1 => h
                .saturating_sub(cfg.delta)
                .clamp(cfg.min, cfg.max)
                .min(h - 1),
            _ => self.ttl,
        }
    }
}

/// Applies `hostfakesplit` with flow context, failing open to Direct on any
/// unsupported packet or unrepresentable parameter combination.
pub(crate) fn apply_with_context(
    profile: &HostFakeSplitProfile,
    packet: &PacketView<'_>,
    ctx: ApplyContext,
) -> TransformPlan {
    build_plan(profile, packet, ctx).unwrap_or_else(|| TransformPlan::direct_view(packet))
}

fn build_plan(
    profile: &HostFakeSplitProfile,
    packet: &PacketView<'_>,
    ctx: ApplyContext,
) -> Option<TransformPlan> {
    if !packet.is_tcp() {
        return None;
    }
    let tcp = packet.tcp()?;
    let flags = tcp.header.flags;
    if plan::has_control_flags(flags) {
        return None;
    }
    client_hello_record(packet)?;
    let payload = packet.tcp_payload()?;
    let info = client_hello_info(payload).ok()?;

    let host_start = info.host_name_offset;
    let host_len = info.host_name_len;
    let host_end = host_start.checked_add(host_len)?;
    if host_start == 0 || host_len == 0 || host_end >= payload.len() {
        return None;
    }

    let real_host_ranges = match profile.midhost {
        Some(pos) => {
            let mid = pos.resolve(payload, &info)?;
            if mid <= host_start || mid >= host_end {
                return None;
            }
            vec![(host_start, mid), (mid, host_end)]
        }
        None => vec![(host_start, host_end)],
    };

    let seq = tcp.header.seq;
    let no_psh_flags = flags & !TCP_FLAG_PSH;

    let prefix_bytes =
        plan::rebuild_tcp(packet, seq, no_psh_flags, payload.get(0..host_start)?, None)?;
    let prefix = plan::rewritten(prefix_bytes, *packet.addr());

    let mut real_host_parts = Vec::with_capacity(real_host_ranges.len());
    for (start, end) in real_host_ranges {
        let seg_seq = seq.wrapping_add(u32::try_from(start).ok()?);
        let seg_bytes = plan::rebuild_tcp(
            packet,
            seg_seq,
            no_psh_flags,
            payload.get(start..end)?,
            None,
        )?;
        real_host_parts.push(plan::rewritten(seg_bytes, *packet.addr()));
    }
    if profile.disorder_after {
        real_host_parts.reverse();
    }

    let suffix_seq = seq.wrapping_add(u32::try_from(host_end).ok()?);
    let suffix_bytes =
        plan::rebuild_tcp(packet, suffix_seq, flags, payload.get(host_end..)?, None)?;
    let suffix = plan::rewritten(suffix_bytes, *packet.addr());

    let fake_ttl = profile.resolve_ttl(ctx);
    let fake_ack = if (flags & TCP_FLAG_ACK) != 0 && profile.ack_offset != 0 {
        Some(tcp.header.ack.wrapping_add_signed(profile.ack_offset))
    } else {
        None
    };
    let fake_options = if profile.tcp_md5 {
        Some(build_md5_options(packet, seq)?)
    } else {
        None
    };
    let fake_seq = seq.wrapping_add(u32::try_from(host_start).ok()?);
    let fake_payload = decoy_host_bytes(&profile.fake_host, host_len);
    let fake_overrides = TcpOverrides {
        ttl: Some(fake_ttl),
        badsum: profile.badsum,
        ip_id_zero: profile.ip_id_zero,
        ack: fake_ack,
        options: fake_options.as_deref(),
    };
    let fake_addr = packet
        .addr()
        .with_impostor(true)
        .with_preserve_tcp_checksum(profile.badsum());
    let fake1_bytes = plan::rebuild_tcp_with(
        packet,
        fake_seq,
        no_psh_flags,
        &fake_payload,
        fake_overrides,
    )?;
    let fake1 = plan::fake(fake1_bytes, fake_addr);

    let fake2 = if profile.nofake2 {
        None
    } else {
        let fake2_bytes = plan::rebuild_tcp_with(
            packet,
            fake_seq,
            no_psh_flags,
            &fake_payload,
            fake_overrides,
        )?;
        Some(plan::fake(fake2_bytes, fake_addr))
    };

    let capacity = 1 + real_host_parts.len() + 1 + usize::from(fake2.is_some()) + 1;
    let mut outputs = Vec::with_capacity(capacity);
    outputs.push(prefix);
    if profile.altorder == 0 {
        outputs.push(fake1);
        outputs.extend(real_host_parts);
    } else {
        outputs.extend(real_host_parts);
        outputs.push(fake1);
    }
    if let Some(fake2) = fake2 {
        outputs.push(fake2);
    }
    outputs.push(suffix);

    Some(TransformPlan {
        original: adpi_model::PacketRecord::new(packet.bytes(), *packet.addr()),
        outputs,
        fake_packets: Vec::new(),
        seq_delta: 0,
    })
}

/// Generates deterministic decoy bytes of exact length `len` from `fake_host`.
fn decoy_host_bytes(fake_host: &DomainName, len: usize) -> Vec<u8> {
    let source = fake_host.as_str().as_bytes();
    source.iter().copied().cycle().take(len).collect()
}

/// Builds a copy of the packet's TCP options with a deterministic 16-byte MD5
/// signature option appended (RFC 2385). Returns `None` if options overflow
/// the 40-byte TCP option area.
fn build_md5_options(packet: &PacketView<'_>, seq: u32) -> Option<Vec<u8>> {
    let tcp = packet.tcp()?;
    let ip_header_len = usize::from(packet.ipv4().header_len);
    let tcp_header_len = usize::from(tcp.header.header_len);
    let opt_start = ip_header_len.checked_add(TCP_MIN_HEADER_LEN)?;
    let opt_end = ip_header_len.checked_add(tcp_header_len)?;
    let existing = packet.bytes().get(opt_start..opt_end)?;

    let mut digest = [0_u8; 16];
    let hi = fnv1a64(&seq.to_be_bytes()).to_be_bytes();
    let lo = fnv1a64(existing).to_be_bytes();
    digest[..8].copy_from_slice(&hi);
    digest[8..].copy_from_slice(&lo);

    append_md5_option(existing, digest)
}

fn append_md5_option(options: &[u8], digest: [u8; 16]) -> Option<Vec<u8>> {
    let mut offset = 0_usize;
    let mut last_non_nop_end = 0_usize;
    while offset < options.len() {
        match *options.get(offset)? {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => offset += 1,
            _ => {
                let len = usize::from(*options.get(offset.checked_add(1)?)?);
                if len < 2 {
                    return None;
                }
                let end = offset.checked_add(len)?;
                if end > options.len() {
                    return None;
                }
                offset = end;
                last_non_nop_end = end;
            }
        }
    }
    let mut extended = options.get(..last_non_nop_end)?.to_vec();
    extended.push(TCP_OPTION_MD5);
    extended.push(18);
    extended.extend_from_slice(&digest);
    while !extended.len().is_multiple_of(4) {
        extended.push(TCP_OPTION_EOL);
    }
    (extended.len() <= MAX_TCP_OPTIONS_LEN).then_some(extended)
}
