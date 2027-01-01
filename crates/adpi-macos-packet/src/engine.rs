//! Bridge from `utunX` IPv4 packets into the shared `adpi-packet` and
//! `adpi-strategies` crates (zero WinDivert, zero `unsafe`).
//!
//! Note: `drop_injected_rst` is always `false` on macOS because `SOCK_RAW`
//! cannot suppress inbound RST packets before XNU's TCP stack sees them.

use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use adpi_core::breaker::{Breaker, BreakerConfig};
use adpi_core::flow_table::{FlowTable, FlowTableConfig};
use adpi_model::{DomainName, Ipv4Cidr, PacketAddr, StrategyId};
use adpi_packet::checksum::{
    checksum16, fix_ipv4_checksum, fix_tcp_checksum, ipv4_header_checksum,
};
use adpi_packet::ip::{IPPROTO_TCP, IPPROTO_UDP};
use adpi_packet::{
    PacketView, IPV4_MIN_HEADER_LEN, TCP_FLAG_ACK, TCP_FLAG_PSH, UDP_MIN_HEADER_LEN,
};
use adpi_strategies::{
    quic_fake, voice_fake, FakeClientHelloTemplate, FakeTlsOptions, QuicFakeProfile, Strategy,
    StrategyProfile, TransformPlan, VoiceFakeProfile,
};

/// Ordered Tier 1 adaptive TCP strategy candidates (proven `ttl>=8` first).
pub const TIER1_TCP_CANDIDATES: &[&str] = &[
    "fake_tls_sni",
    "fake_tls_ttl64",
    "fake_tls_md5",
    "fake_tls_autottl",
    "fake_tls",
    "tls_record_split",
    "direct",
];

/// Default decoy SNI used for `fake_tls`, `fake_tls_sni`, and `quic_fake`.
pub const DEFAULT_FAKE_SNI: &str = "www.google.com";

/// Default TTL used for `fake_tls` and `fake_tls_sni`.
pub const DEFAULT_FAKE_TTL: u8 = 8;

/// Default TTL used for UDP QUIC/voice decoy packets.
pub const DEFAULT_UDP_FAKE_TTL: u8 = 3;

/// TTL used for passive BPF voice decoy packets.
pub const VOICE_FAKE_TTL: u8 = 8;

/// Number of fake QUIC Initial datagrams emitted per passive voice discovery packet.
pub const VOICE_FAKE_REPEATS: u8 = 4;

/// Minimum cooldown between passive voice decoy bursts for the same 3-tuple flow.
pub const VOICE_FAKE_COOLDOWN: Duration = Duration::from_millis(1000);

/// Maximum number of concurrent flows tracked by [`VoiceFakeTracker`].
pub const VOICE_FAKE_MAX_FLOWS: usize = 256;

/// Status string reporting UDP decoy support in `DryRunReport`.
pub const UDP_STATUS: &str = "quic_fake_and_voice_fake_enabled";

/// Maximum number of destination IPs tracked by `Tier1Adaptive`.
pub const MAX_ADAPTIVE_DESTINATIONS: usize = 1024;

/// TTL for persisted Tier 1 learned strategies (24 hours).
pub const LEARNED_TTL_SECS: u64 = 86_400;

/// Maximum accepted size in bytes for a persisted Tier 1 learned strategy file.
pub const LEARNED_MAX_BYTES: usize = 65_536;

/// Maximum number of persisted Tier 1 learned strategy entries.
pub const LEARNED_MAX_ENTRIES: usize = 256;

/// Deterministic FNV-1a 64-bit hash over `subnet_key`, `0x00`, and lowercased `host`.
///
/// Returned as 16 lowercase hex characters so raw hostnames are never written to disk.
#[must_use]
pub fn fnv1a_64_hex(subnet_key: &str, host: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in subnet_key.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= 0;
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for b in host.bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Returns the `/24` subnet key for an IPv4 address (e.g. `"192.168.0.0/24"`).
#[must_use]
pub fn subnet_key_v4(ip: Ipv4Addr) -> String {
    let [a, b, c, _] = ip.octets();
    format!("{a}.{b}.{c}.0/24")
}

/// Cooldown window during which a failed IP is ranked behind healthy IPs.
pub const IP_COOLDOWN: Duration = Duration::from_secs(60);

const ADAPTIVE_BREAKER_FAILURES: u32 = 1;
const ADAPTIVE_BREAKER_WINDOW: Duration = Duration::from_secs(60);
const ADAPTIVE_BREAKER_COOLDOWN: Duration = Duration::from_secs(30);
const ADAPTIVE_BREAKER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Offset of the IPv4 header checksum field.
const IPV4_CHECKSUM_OFFSET: usize = 10;
/// Offset of the IPv4 source address field.
const IPV4_SRC_OFFSET: usize = 12;
/// Offset of the UDP checksum field inside a UDP header.
const UDP_CHECKSUM_OFFSET: usize = 6;

/// Whether macOS `SOCK_RAW` can drop inbound RST packets before XNU sees them.
pub const DROP_INJECTED_RST: bool = false;

/// Rewrite the source IPv4 address of an outbound packet and recompute IPv4
/// header and TCP/UDP checksums using `adpi_packet::checksum`.
///
/// Must run *before* `adpi_strategies::Strategy::apply` so that intentional
/// `badsum` corruption on fake packets stays intact while real packets carry
/// the valid physical egress IP and checksums.
#[must_use]
pub fn rewrite_src_ipv4(packet: &[u8], new_src: Ipv4Addr) -> Option<Vec<u8>> {
    if packet.len() < IPV4_MIN_HEADER_LEN || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || packet.len() < total_len {
        return None;
    }
    // Leave fragmented packets untouched (checksums apply to the reassembled packet).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    let protocol = packet[9];
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let segment = &packet[ihl..total_len];

    let mut out = packet[..total_len].to_vec();
    out[IPV4_SRC_OFFSET..IPV4_SRC_OFFSET + 4].copy_from_slice(&new_src.octets());

    match protocol {
        IPPROTO_TCP => {
            fix_ipv4_checksum(&mut out).ok()?;
            fix_tcp_checksum(&mut out).ok()?;
        }
        IPPROTO_UDP => {
            if segment.len() < UDP_MIN_HEADER_LEN {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
            if udp_len < UDP_MIN_HEADER_LEN || udp_len > segment.len() {
                return None;
            }
            let hdr_sum = ipv4_header_checksum(&out).ok()?;
            out[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&hdr_sum.to_be_bytes());
            let udp_len_u16 = u16::try_from(udp_len).ok()?;
            let udp_slice = &segment[..udp_len];
            let mut pseudo_and_udp = Vec::with_capacity(12 + udp_len);
            pseudo_and_udp.extend_from_slice(&new_src.octets());
            pseudo_and_udp.extend_from_slice(&dst.octets());
            pseudo_and_udp.extend_from_slice(&[0, IPPROTO_UDP]);
            pseudo_and_udp.extend_from_slice(&udp_len_u16.to_be_bytes());
            pseudo_and_udp.extend_from_slice(udp_slice);
            pseudo_and_udp[12 + UDP_CHECKSUM_OFFSET..12 + UDP_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&[0, 0]);
            let udp_sum = checksum16(&pseudo_and_udp);
            let cksum_off = ihl + UDP_CHECKSUM_OFFSET;
            out[cksum_off..cksum_off + 2].copy_from_slice(&udp_sum.to_be_bytes());
        }
        _ => {
            let hdr_sum = ipv4_header_checksum(&out).ok()?;
            out[IPV4_CHECKSUM_OFFSET..IPV4_CHECKSUM_OFFSET + 2]
                .copy_from_slice(&hdr_sum.to_be_bytes());
        }
    }

    Some(out)
}

/// Per-destination adaptive TCP strategy selector backed by `adpi_core::breaker::Breaker`.
///
/// Tries `TIER1_TCP_CANDIDATES` in order (`fake_tls` -> `tls_record_split` -> `direct`)
/// and opens the breaker for a candidate after 2 failures within 60s (30s cooldown,
/// 10s probe timeout). State is bounded to `MAX_ADAPTIVE_DESTINATIONS` entries.
#[derive(Debug)]
pub struct Tier1Adaptive {
    destinations: HashMap<Ipv4Addr, [Breaker; TIER1_TCP_CANDIDATES.len()]>,
    config: BreakerConfig,
}

impl Default for Tier1Adaptive {
    fn default() -> Self {
        Self::new()
    }
}

impl Tier1Adaptive {
    /// Creates a new bounded adaptive selector with Tier 1 breaker thresholds.
    #[must_use]
    pub fn new() -> Self {
        Self {
            destinations: HashMap::new(),
            config: BreakerConfig {
                failures: ADAPTIVE_BREAKER_FAILURES,
                window: ADAPTIVE_BREAKER_WINDOW,
                cooldown: ADAPTIVE_BREAKER_COOLDOWN,
                probe_timeout: ADAPTIVE_BREAKER_PROBE_TIMEOUT,
            },
        }
    }

    fn entry_mut(&mut self, dst: Ipv4Addr) -> &mut [Breaker; TIER1_TCP_CANDIDATES.len()] {
        if !self.destinations.contains_key(&dst)
            && self.destinations.len() >= MAX_ADAPTIVE_DESTINATIONS
        {
            if let Some(evict_key) = self.destinations.keys().next().copied() {
                self.destinations.remove(&evict_key);
            }
        }
        let config = self.config;
        self.destinations
            .entry(dst)
            .or_insert_with(|| std::array::from_fn(|_| Breaker::new(config)))
    }

    /// Selects the highest-priority TCP strategy whose breaker permits traffic to `dst`.
    ///
    /// Falls back to `"direct"` if all candidate breakers are currently open.
    #[must_use]
    pub fn select_tcp_strategy(&mut self, dst: Ipv4Addr, now: Duration) -> &'static str {
        let breakers = self.entry_mut(dst);
        for (idx, candidate) in TIER1_TCP_CANDIDATES.iter().enumerate() {
            if breakers[idx].permits(now) {
                return candidate;
            }
        }
        "direct"
    }

    /// Records a handshake/flow outcome for `(dst, strategy)`.
    pub fn record_outcome(&mut self, dst: Ipv4Addr, strategy: &str, success: bool, now: Duration) {
        let Some(idx) = TIER1_TCP_CANDIDATES.iter().position(|c| *c == strategy) else {
            return;
        };
        let breakers = self.entry_mut(dst);
        if success {
            breakers[idx].record_success(now);
        } else {
            let _ = breakers[idx].record_failure(now);
        }
    }

    /// Builds a `fake_tls_sni` strategy (`badsum=false`) with an explicit TTL.
    #[must_use]
    pub fn build_fake_tls_sni_with_ttl(ttl: u8) -> Option<Strategy> {
        let sni = DomainName::parse(DEFAULT_FAKE_SNI).ok()?;
        Strategy::fake_tls_with_options(
            StrategyId::new("fake_tls_sni"),
            FakeTlsOptions {
                sni,
                ttl: ttl.clamp(1, 8),
                repeats: 2,
                seq_offset: 1000,
                split_at: 1,
                split_positions: Vec::new(),
                disorder: false,
                seqovl: 0,
                rnd: false,
                dupsid: false,
                rndsni: Vec::new(),
                tcp_md5: false,
                tcp_ts_up: false,
                ack_offset: 0,
                ip_id_zero: false,
                badsum: false,
                auto_ttl: None,
                tcp_ts_offset: 0,
                tcp_seq_offset: None,
                tcp_flags_unset_ack: false,
                template: FakeClientHelloTemplate::default(),
            },
        )
        .ok()
    }

    /// Builds a `fake_tls_md5` strategy (`tcp_md5=true`, `badsum=false`) with an explicit TTL.
    #[must_use]
    pub fn build_fake_tls_md5(ttl: u8) -> Option<Strategy> {
        let sni = DomainName::parse(DEFAULT_FAKE_SNI).ok()?;
        Strategy::fake_tls_with_options(
            StrategyId::new("fake_tls_md5"),
            FakeTlsOptions {
                sni,
                ttl: ttl.clamp(1, 8),
                repeats: 2,
                seq_offset: 1000,
                split_at: 1,
                split_positions: Vec::new(),
                disorder: false,
                seqovl: 0,
                rnd: false,
                dupsid: false,
                rndsni: Vec::new(),
                tcp_md5: true,
                tcp_ts_up: false,
                ack_offset: 0,
                ip_id_zero: false,
                badsum: false,
                auto_ttl: None,
                tcp_ts_offset: 0,
                tcp_seq_offset: None,
                tcp_flags_unset_ack: false,
                template: FakeClientHelloTemplate::default(),
            },
        )
        .ok()
    }

    /// Builds a `Strategy` by Tier 1 name.
    ///
    /// Supports `"direct"`, `"tls_record_split"`, `"fake_tls"` (with `badsum`,
    /// `ttl=64`, `repeats=2`, `seq_offset=1000`, `split_at=1`),
    /// `"fake_tls_sni"` (`ttl=8`, `badsum=false`),
    /// `"fake_tls_ttl64"` (`ttl=64`, `badsum=false`),
    /// `"fake_tls_md5"` (`ttl=64`, `tcp_md5=true`), and
    /// `"fake_tls_autottl"` (same options as `fake_tls_sni`, using
    /// per-connection `SYN+ACK` TTL clamped to `>= 8` in `--proxy-fake`).
    #[must_use]
    pub fn build_strategy(name: &str) -> Option<Strategy> {
        match name {
            "direct" => Some(Strategy::direct()),
            "tls_record_split" => {
                Strategy::tls_record_split(StrategyId::new("tls_record_split"), 1).ok()
            }
            "fake_tls_autottl" | "fake_tls_seq0" | "fake_tls_sni" => {
                Self::build_fake_tls_sni_with_ttl(DEFAULT_FAKE_TTL)
            }
            "fake_tls_ttl5" => Self::build_fake_tls_sni_with_ttl(5),
            "fake_tls_ttl64" => Self::build_fake_tls_sni_with_ttl(64),
            "fake_tls_md5" => Self::build_fake_tls_md5(64),
            "fake_tls" => {
                let sni = DomainName::parse(DEFAULT_FAKE_SNI).ok()?;
                Strategy::fake_tls_with_options(
                    StrategyId::new(name),
                    FakeTlsOptions {
                        sni,
                        ttl: DEFAULT_FAKE_TTL,
                        repeats: 2,
                        seq_offset: 1000,
                        split_at: 1,
                        split_positions: Vec::new(),
                        disorder: false,
                        seqovl: 0,
                        rnd: false,
                        dupsid: false,
                        rndsni: Vec::new(),
                        tcp_md5: false,
                        tcp_ts_up: false,
                        ack_offset: 0,
                        ip_id_zero: false,
                        badsum: true,
                        auto_ttl: None,
                        tcp_ts_offset: 0,
                        tcp_seq_offset: None,
                        tcp_flags_unset_ack: false,
                        template: FakeClientHelloTemplate::default(),
                    },
                )
                .ok()
            }
            _ => None,
        }
    }

    /// Returns the number of currently tracked destination IPs.
    #[must_use]
    pub fn tracked_destinations(&self) -> usize {
        self.destinations.len()
    }
}

/// Per-hostname adaptive TCP strategy selector sharing `TIER1_TCP_CANDIDATES`
/// and `BreakerConfig` with [`Tier1Adaptive`].
///
/// Used by `--proxy-fake` so multi-IP round-robin domains (e.g. Cloudflare
/// hosts like `discord.com`) fail over across retries instead of resetting on
/// each rotated IP.
#[derive(Debug)]
pub struct Tier1HostAdaptive {
    subnet_key: String,
    hosts: HashMap<String, [Breaker; TIER1_TCP_CANDIDATES.len()]>,
    preferred: HashMap<String, (usize, u64)>,
    config: BreakerConfig,
}

impl Default for Tier1HostAdaptive {
    fn default() -> Self {
        Self::new()
    }
}

impl Tier1HostAdaptive {
    /// Creates a new bounded hostname-keyed adaptive selector using the `"default"` subnet key.
    #[must_use]
    pub fn new() -> Self {
        Self::with_subnet("default".to_owned())
    }

    /// Creates a new bounded hostname-keyed adaptive selector scoped to `subnet_key`.
    #[must_use]
    pub fn with_subnet(subnet_key: String) -> Self {
        Self {
            subnet_key,
            hosts: HashMap::new(),
            preferred: HashMap::new(),
            config: BreakerConfig {
                failures: ADAPTIVE_BREAKER_FAILURES,
                window: ADAPTIVE_BREAKER_WINDOW,
                cooldown: ADAPTIVE_BREAKER_COOLDOWN,
                probe_timeout: ADAPTIVE_BREAKER_PROBE_TIMEOUT,
            },
        }
    }

    fn entry_mut(&mut self, host: &str) -> &mut [Breaker; TIER1_TCP_CANDIDATES.len()] {
        if !self.hosts.contains_key(host) && self.hosts.len() >= MAX_ADAPTIVE_DESTINATIONS {
            if let Some(evict_key) = self.hosts.keys().next().cloned() {
                self.hosts.remove(&evict_key);
            }
        }
        let config = self.config;
        self.hosts
            .entry(host.to_owned())
            .or_insert_with(|| std::array::from_fn(|_| Breaker::new(config)))
    }

    /// Selects the highest-priority TCP strategy whose breaker permits `host`.
    ///
    /// Prefers a previously learned strategy for `(subnet_key, host)` if its breaker permits.
    #[must_use]
    pub fn select_tcp_strategy(&mut self, host: &str, now: Duration) -> &'static str {
        let key = fnv1a_64_hex(&self.subnet_key, host);
        let pref_idx = self.preferred.get(&key).map(|&(idx, _)| idx);
        let breakers = self.entry_mut(host);
        if let Some(idx) = pref_idx {
            if idx < TIER1_TCP_CANDIDATES.len() && breakers[idx].permits(now) {
                return TIER1_TCP_CANDIDATES[idx];
            }
        }
        for (idx, candidate) in TIER1_TCP_CANDIDATES.iter().enumerate() {
            if breakers[idx].permits(now) {
                return candidate;
            }
        }
        "direct"
    }

    /// Records a handshake/flow outcome for `(host, strategy)` with a Unix wall-clock timestamp.
    ///
    /// Returns `true` if the preferred strategy entry was added, changed, or removed.
    pub fn record_outcome_with_wall_time(
        &mut self,
        host: &str,
        strategy: &str,
        success: bool,
        now: Duration,
        unix_secs: u64,
    ) -> bool {
        let Some(idx) = TIER1_TCP_CANDIDATES.iter().position(|c| *c == strategy) else {
            return false;
        };
        let key = fnv1a_64_hex(&self.subnet_key, host);
        let breakers = self.entry_mut(host);
        if success {
            breakers[idx].record_success(now);
            let changed = self.preferred.get(&key).map(|&(prev, _)| prev) != Some(idx);
            if !self.preferred.contains_key(&key) && self.preferred.len() >= LEARNED_MAX_ENTRIES {
                if let Some(oldest_key) = self
                    .preferred
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.preferred.remove(&oldest_key);
                }
            }
            self.preferred.insert(key, (idx, unix_secs));
            changed
        } else {
            let _ = breakers[idx].record_failure(now);
            if self.preferred.get(&key).map(|&(prev, _)| prev) == Some(idx) {
                self.preferred.remove(&key);
                true
            } else {
                false
            }
        }
    }

    /// Records a handshake/flow outcome for `(host, strategy)`.
    pub fn record_outcome(&mut self, host: &str, strategy: &str, success: bool, now: Duration) {
        let _ = self.record_outcome_with_wall_time(host, strategy, success, now, 0);
    }

    /// Clears per-host state for a subnet change and loads saved preferences for `new_subnet`.
    ///
    /// Returns the number of entries loaded from `path` (`0` if `path` is `None`).
    pub fn switch_subnet(
        &mut self,
        new_subnet: String,
        path: Option<&Path>,
        now_unix: u64,
    ) -> usize {
        self.hosts.clear();
        self.preferred.clear();
        self.subnet_key = new_subnet;
        match path {
            Some(p) => self.load_from_file(p, now_unix),
            None => 0,
        }
    }

    /// Loads privacy-safe learned strategy preferences from `path` for the current subnet.
    ///
    /// Returns the number of valid, non-expired entries loaded (0 if missing or corrupt).
    pub fn load_from_file(&mut self, path: &Path, now_unix: u64) -> usize {
        let Ok(file) = std::fs::File::open(path) else {
            return 0;
        };
        let mut buf = Vec::new();
        if file
            .take((LEARNED_MAX_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            return 0;
        }
        if buf.len() > LEARNED_MAX_BYTES {
            return 0;
        }
        let Ok(root) = serde_json::from_slice::<serde_json::Value>(&buf) else {
            return 0;
        };
        let Some(obj) = root.as_object() else {
            return 0;
        };
        if obj.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
            return 0;
        }
        let Some(entries) = obj.get("entries").and_then(serde_json::Value::as_array) else {
            return 0;
        };
        let mut loaded = 0usize;
        for item in entries {
            if self.preferred.len() >= LEARNED_MAX_ENTRIES {
                break;
            }
            let Some(e) = item.as_object() else {
                continue;
            };
            let Some(subnet) = e.get("s").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if subnet != self.subnet_key {
                continue;
            }
            let Some(key) = e.get("k").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if key.len() != 16
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                continue;
            }
            let Some(strat) = e.get("t").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(idx) = TIER1_TCP_CANDIDATES.iter().position(|c| *c == strat) else {
                continue;
            };
            let Some(updated_at) = e.get("u").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            if now_unix.saturating_sub(updated_at) > LEARNED_TTL_SECS {
                continue;
            }
            self.preferred.insert(key.to_owned(), (idx, updated_at));
            loaded += 1;
        }
        loaded
    }

    /// Atomically persists non-expired learned strategy preferences to `path` with mode `0600`.
    ///
    /// Refuses to run as root (`euid == 0`) on macOS.
    pub fn save_to_file(&self, path: &Path, now_unix: u64) -> std::io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: geteuid takes no arguments and cannot fail.
            if unsafe { libc::geteuid() } == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to write learned state as root",
                ));
            }
        }

        use std::io::Write;

        let subnet_json = serde_json::to_string(&self.subnet_key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut items: Vec<(&String, &(usize, u64))> = self
            .preferred
            .iter()
            .filter(|(_, (idx, ts))| {
                *idx < TIER1_TCP_CANDIDATES.len()
                    && now_unix.saturating_sub(*ts) <= LEARNED_TTL_SECS
            })
            .collect();
        items.sort_by_key(|(k, _)| k.as_str());
        if items.len() > LEARNED_MAX_ENTRIES {
            items.truncate(LEARNED_MAX_ENTRIES);
        }

        let mut out = String::with_capacity(64 + items.len() * 96);
        out.push_str("{\"v\":1,\"entries\":[\n");
        for (i, (key, &(idx, ts))) in items.iter().enumerate() {
            let strat = TIER1_TCP_CANDIDATES[idx];
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("  {\"s\":");
            out.push_str(&subnet_json);
            out.push_str(",\"k\":\"");
            out.push_str(key);
            out.push_str("\",\"t\":\"");
            out.push_str(strat);
            out.push_str("\",\"u\":");
            out.push_str(&ts.to_string());
            out.push('}');
        }
        if !items.is_empty() {
            out.push('\n');
        }
        out.push_str("]}\n");

        if out.len() > LEARNED_MAX_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "learned state exceeds maximum allowed size",
            ));
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
        let tmp_path = std::path::PathBuf::from(tmp_os);

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(out.as_bytes())?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, path)
    }
}

const MAX_HOST_IPS: usize = 8;

/// TTL for cached hostname-to-IPv4 DNS resolutions in [`DnsCache`].
pub const DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Extended TTL for DNS-pinned hosts resolved via DoH in [`DnsCache`].
pub const PINNED_DNS_CACHE_TTL: Duration = Duration::from_secs(600);

/// Maximum number of hostnames retained in [`DnsCache`].
pub const DNS_CACHE_MAX_HOSTS: usize = 256;

/// Maximum number of candidate IPs attempted during initial TCP connect failover.
pub const MAX_CONNECT_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    ips: Vec<Ipv4Addr>,
    expires_at: Duration,
}

/// Bounded in-memory DNS cache keyed by hostname (case-insensitive) with a
/// 60-second default TTL (or custom TTL via [`DnsCache::insert_with_ttl`])
/// and 256-host cap.
#[derive(Debug, Default)]
pub struct DnsCache {
    entries: HashMap<String, DnsCacheEntry>,
}

impl DnsCache {
    /// Creates a new empty DNS cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cached IPv4 addresses for `host` if present and not expired at `now`.
    #[must_use]
    pub fn get(&self, host: &str, now: Duration) -> Option<Vec<Ipv4Addr>> {
        let key = host.to_ascii_lowercase();
        let entry = self.entries.get(&key)?;
        if now >= entry.expires_at {
            return None;
        }
        Some(entry.ips.clone())
    }

    /// Inserts `ips` for `host` at timestamp `now` using [`DNS_CACHE_TTL`].
    pub fn insert(&mut self, host: &str, ips: Vec<Ipv4Addr>, now: Duration) {
        self.insert_with_ttl(host, ips, DNS_CACHE_TTL, now);
    }

    /// Inserts `ips` for `host` at timestamp `now` with an explicit `ttl`.
    ///
    /// Enforces [`DNS_CACHE_MAX_HOSTS`] by evicting expired entries first, then
    /// the soonest-to-expire entry if still full.
    pub fn insert_with_ttl(
        &mut self,
        host: &str,
        ips: Vec<Ipv4Addr>,
        ttl: Duration,
        now: Duration,
    ) {
        if ips.is_empty() {
            return;
        }
        let key = host.to_ascii_lowercase();
        if !self.entries.contains_key(&key) && self.entries.len() >= DNS_CACHE_MAX_HOSTS {
            self.entries.retain(|_, entry| now < entry.expires_at);
            if self.entries.len() >= DNS_CACHE_MAX_HOSTS {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        self.entries.insert(
            key,
            DnsCacheEntry {
                ips,
                expires_at: now.saturating_add(ttl),
            },
        );
    }

    /// Removes any cached entry for `host`.
    pub fn invalidate(&mut self, host: &str) {
        let key = host.to_ascii_lowercase();
        self.entries.remove(&key);
    }

    /// Clears all cached DNS entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Attempts to connect to up to [`MAX_CONNECT_ATTEMPTS`] candidate IPs using
/// `connect_fn`, marking failed IPs as degraded in `ip_health`.
///
/// On success, returns `(connected_ip, stream, remaining_candidates)` where
/// `remaining_candidates` starts at the connected IP followed by untried
/// candidates so callers do not retry IPs that already failed to connect.
pub fn connect_first_reachable_with<T, E, F>(
    candidate_ips: &[Ipv4Addr],
    ip_health: &std::sync::Mutex<IpHealthTable>,
    now: Duration,
    mut connect_fn: F,
) -> Option<(Ipv4Addr, T, Vec<Ipv4Addr>)>
where
    F: FnMut(Ipv4Addr) -> Result<T, E>,
{
    let limit = candidate_ips.len().min(MAX_CONNECT_ATTEMPTS);
    for (idx, &ip) in candidate_ips[..limit].iter().enumerate() {
        match connect_fn(ip) {
            Ok(stream) => {
                let mut ordered = Vec::with_capacity(candidate_ips.len().saturating_sub(idx));
                ordered.push(ip);
                ordered.extend_from_slice(&candidate_ips[idx + 1..]);
                return Some((ip, stream, ordered));
            }
            Err(_) => {
                if let Ok(mut health) = ip_health.lock() {
                    health.mark_failed(ip, now);
                }
            }
        }
    }
    None
}

/// Bounded per-IP health tracker that ranks healthy IPs ahead of recently
/// failed IPs during multi-IP failover in `--proxy-fake`.
#[derive(Debug, Default)]
pub struct IpHealthTable {
    failed_at: HashMap<Ipv4Addr, Duration>,
    host_ips: HashMap<String, Vec<Ipv4Addr>>,
}

impl IpHealthTable {
    /// Creates a new empty bounded IP health table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `ip` as recently failed at timestamp `now`.
    ///
    /// Enforces [`MAX_ADAPTIVE_DESTINATIONS`] by evicting expired entries
    /// first, then the oldest recorded entry if still full.
    pub fn mark_failed(&mut self, ip: Ipv4Addr, now: Duration) {
        if !self.failed_at.contains_key(&ip) && self.failed_at.len() >= MAX_ADAPTIVE_DESTINATIONS {
            self.failed_at
                .retain(|_, failed_time| now.saturating_sub(*failed_time) < IP_COOLDOWN);
            if self.failed_at.len() >= MAX_ADAPTIVE_DESTINATIONS {
                if let Some(oldest_ip) = self
                    .failed_at
                    .iter()
                    .min_by_key(|(_, failed_time)| **failed_time)
                    .map(|(addr, _)| *addr)
                {
                    self.failed_at.remove(&oldest_ip);
                }
            }
        }
        self.failed_at.insert(ip, now);
    }

    /// Clears any failure record for `ip`.
    pub fn mark_ok(&mut self, ip: Ipv4Addr) {
        self.failed_at.remove(&ip);
    }

    /// Clears all recorded IP health failures and remembered host IPs.
    pub fn clear(&mut self) {
        self.failed_at.clear();
        self.host_ips.clear();
    }

    /// Remembers `ip` as a known candidate IP for `host`.
    ///
    /// Bounds total tracked hosts to [`MAX_ADAPTIVE_DESTINATIONS`] and each
    /// host's IP list to `MAX_HOST_IPS` (8) unique entries.
    pub fn remember_host_ip(&mut self, host: &str, ip: Ipv4Addr) {
        if !self.host_ips.contains_key(host) && self.host_ips.len() >= MAX_ADAPTIVE_DESTINATIONS {
            if let Some(evict_key) = self.host_ips.keys().next().cloned() {
                self.host_ips.remove(&evict_key);
            }
        }
        let ips = self.host_ips.entry(host.to_owned()).or_default();
        if !ips.contains(&ip) {
            if ips.len() >= MAX_HOST_IPS {
                ips.remove(0);
            }
            ips.push(ip);
        }
    }

    /// Merges `resolved` IPs with any remembered IPs for `host` without
    /// duplicates and ranks non-degraded IPs ahead of degraded ones.
    #[must_use]
    pub fn merge_and_rank(
        &self,
        host: &str,
        resolved: &[Ipv4Addr],
        now: Duration,
    ) -> Vec<Ipv4Addr> {
        let mut merged = Vec::with_capacity(resolved.len() + MAX_HOST_IPS);
        for &ip in resolved {
            if !merged.contains(&ip) {
                merged.push(ip);
            }
        }
        if let Some(remembered) = self.host_ips.get(host) {
            for &ip in remembered {
                if !merged.contains(&ip) {
                    merged.push(ip);
                }
            }
        }
        self.rank_candidates(&merged, now)
    }

    /// Returns `true` if `ip` failed within [`IP_COOLDOWN`] of `now`.
    #[must_use]
    pub fn is_degraded(&self, ip: Ipv4Addr, now: Duration) -> bool {
        self.failed_at
            .get(&ip)
            .is_some_and(|failed_time| now.saturating_sub(*failed_time) < IP_COOLDOWN)
    }

    /// Returns a stable partition of `ips` with non-degraded IPs first and
    /// degraded IPs last.
    #[must_use]
    pub fn rank_candidates(&self, ips: &[Ipv4Addr], now: Duration) -> Vec<Ipv4Addr> {
        let mut healthy = Vec::with_capacity(ips.len());
        let mut degraded = Vec::new();
        for &ip in ips {
            if self.is_degraded(ip, now) {
                degraded.push(ip);
            } else {
                healthy.push(ip);
            }
        }
        healthy.extend(degraded);
        healthy
    }
}

/// Tracks per-flow cooldowns for passive BPF voice/RakNet decoy injection.
pub struct VoiceFakeTracker {
    flows: HashMap<(u16, Ipv4Addr, u16), Duration>,
}

impl Default for VoiceFakeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceFakeTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    /// Clears all tracked flows (e.g. on network change).
    pub fn clear(&mut self) {
        self.flows.clear();
    }

    /// Returns `true` and records `now` if a decoy burst should be injected for
    /// `(src_port, dst_ip, dst_port)`.
    pub fn should_inject(
        &mut self,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        now: Duration,
    ) -> bool {
        let key = (src_port, dst_ip, dst_port);
        if let Some(&prev) = self.flows.get(&key) {
            if now.saturating_sub(prev) < VOICE_FAKE_COOLDOWN {
                return false;
            }
        } else if self.flows.len() >= VOICE_FAKE_MAX_FLOWS {
            self.flows
                .retain(|_, ts| now.saturating_sub(*ts) < VOICE_FAKE_COOLDOWN);
            if self.flows.len() >= VOICE_FAKE_MAX_FLOWS {
                if let Some(oldest_key) =
                    self.flows.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| *k)
                {
                    self.flows.remove(&oldest_key);
                }
            }
        }
        self.flows.insert(key, now);
        true
    }
}

/// Builds a passive BPF `voice_fake` burst plus a TTL-decremented copy of the
/// original discovery datagram for Discord voice and Roblox RakNet UDP flows.
///
/// Requires `ip_pkt[8] >= 32` so injected `TTL=8` fakes can never re-trigger
/// passive capture loops, and enforces `route_guard::validate_scoped_cidr`.
#[must_use]
#[allow(clippy::type_complexity)]
pub fn build_passive_voice_fake_burst(
    ip_pkt: &[u8],
    expected_src_ip: Ipv4Addr,
    dns_ips: &[Ipv4Addr],
) -> Option<(Ipv4Addr, u16, u16, Vec<Vec<u8>>, Vec<u8>)> {
    if ip_pkt.len() < IPV4_MIN_HEADER_LEN + UDP_MIN_HEADER_LEN {
        return None;
    }
    if (ip_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip_pkt[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]));
    if total_len > ip_pkt.len() || total_len < ihl + UDP_MIN_HEADER_LEN {
        return None;
    }
    if ip_pkt[9] != IPPROTO_UDP {
        return None;
    }
    // Loop-prevention guard: injected fakes use TTL=8 and must never re-trigger.
    if ip_pkt[8] < 32 {
        return None;
    }
    let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
    if src_ip != expected_src_ip {
        return None;
    }
    let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
    let cidr = Ipv4Cidr::parse(&format!("{dst_ip}/32")).ok()?;
    if crate::route_guard::validate_scoped_cidr(cidr, dns_ips).is_err() {
        return None;
    }

    let udp = &ip_pkt[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < UDP_MIN_HEADER_LEN || ihl + udp_len > total_len {
        return None;
    }
    let payload = &udp[UDP_MIN_HEADER_LEN..udp_len];
    if !voice_fake::is_voice_port(dst_port) || !voice_fake::is_discovery_payload(payload) {
        return None;
    }

    let bounded = &ip_pkt[..total_len];
    let view = PacketView::parse(bounded, &PacketAddr::outbound()).ok()?;
    let profile = VoiceFakeProfile::new(VOICE_FAKE_TTL, VOICE_FAKE_REPEATS).ok()?;
    let fakes: Vec<Vec<u8>> = voice_fake::fake_datagrams(&view, profile)
        .into_iter()
        .map(|p| p.bytes)
        .collect();
    if fakes.is_empty() {
        return None;
    }

    let mut orig = bounded.to_vec();
    orig[8] = orig[8].saturating_sub(1);
    let _ = fix_ipv4_checksum(&mut orig);
    Some((dst_ip, src_port, dst_port, fakes, orig))
}

/// Applies WinDivert-free UDP decoy strategies (`quic_fake` on UDP/443, `voice_fake`
/// on Discord voice / RakNet discovery ports) while always keeping the real packet untouched.
fn transform_udp_outbound(view: &PacketView<'_>) -> TransformPlan {
    let mut plan = TransformPlan::direct(view.bytes(), view.addr());
    let Some(udp) = view.udp() else {
        return plan;
    };
    let dst_port = udp.header.dst_port;
    if dst_port == 443 {
        if let Some(profile) = DomainName::parse(DEFAULT_FAKE_SNI)
            .ok()
            .and_then(|h| QuicFakeProfile::new(h, DEFAULT_UDP_FAKE_TTL, 1).ok())
        {
            plan.fake_packets = quic_fake::fake_initial(view, &profile);
        }
    } else if voice_fake::is_voice_port(dst_port) {
        if let Ok(profile) = VoiceFakeProfile::new(DEFAULT_UDP_FAKE_TTL, 2) {
            plan.fake_packets = voice_fake::fake_datagrams(view, profile);
        }
    }
    plan
}

/// Process one raw outbound IPv4 packet through SNAT (if `egress_ip` is `Some`),
/// then `adpi_packet` + `adpi_strategies`.
///
/// Always fails open (returns a direct single-packet plan) on parse errors or
/// unsupported packets (IPv6, fragments, non-TCP/UDP).
#[must_use]
pub fn transform_outbound_ipv4(
    packet: &[u8],
    egress_ip: Option<Ipv4Addr>,
    strategy: &Strategy,
) -> (TransformPlan, Option<Ipv4Addr>) {
    let addr = PacketAddr::outbound();
    let rewritten = egress_ip.and_then(|ip| rewrite_src_ipv4(packet, ip));
    let effective = rewritten.as_deref().unwrap_or(packet);
    let Ok(view) = PacketView::parse(effective, &addr) else {
        return (TransformPlan::direct(effective, &addr), ipv4_dst(effective));
    };
    let Some(ipv4) = view.ipv4() else {
        return (TransformPlan::direct(effective, &addr), None);
    };
    let dst = ipv4.dst;
    let plan = if view.udp().is_some() && !matches!(strategy.profile, StrategyProfile::Direct) {
        transform_udp_outbound(&view)
    } else {
        strategy.apply(&view)
    };
    (plan, Some(dst))
}

/// Synthesize fake TLS IPv4/TCP decoy packets for a proxy-originated ClientHello.
///
/// Only emits packets when `client_hello` starts with a TLS Handshake record
/// (`0x16 0x03 ...`, at least 6 bytes) and `strategy` is not `Direct`.
/// When `tcp_ts` is `Some((peer_tsval, our_tsval))`, includes a 12-byte RFC 7323
/// Timestamp option (`NOP, NOP, TS`) matching XNU's real TCP header.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_fake_tls_packets(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    client_hello: &[u8],
    strategy: &Strategy,
    tcp_ts: Option<(u32, u32)>,
) -> Vec<Vec<u8>> {
    if client_hello.len() < 6 || client_hello[0] != 0x16 || client_hello[1] != 0x03 {
        return Vec::new();
    }
    if matches!(strategy.profile, StrategyProfile::Direct) {
        return Vec::new();
    }
    let tcp_hdr_len = if tcp_ts.is_some() { 32usize } else { 20usize };
    let ip_tcp_len = 20usize + tcp_hdr_len;
    let Some(total_len_usize) = ip_tcp_len.checked_add(client_hello.len()) else {
        return Vec::new();
    };
    let Ok(total_len) = u16::try_from(total_len_usize) else {
        return Vec::new();
    };

    let mut pkt = vec![0u8; total_len_usize];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    // TCP header (20 bytes base + optional 12-byte RFC 7323 Timestamp option)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = if tcp_ts.is_some() { 0x80 } else { 0x50 };
    pkt[33] = TCP_FLAG_ACK | TCP_FLAG_PSH;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    if let Some((peer_tsval, our_tsval)) = tcp_ts {
        pkt[40..44].copy_from_slice(&[1, 1, 8, 10]);
        pkt[44..48].copy_from_slice(&our_tsval.to_be_bytes());
        pkt[48..52].copy_from_slice(&peer_tsval.to_be_bytes());
    }

    pkt[ip_tcp_len..].copy_from_slice(client_hello);
    if fix_ipv4_checksum(&mut pkt).is_err() || fix_tcp_checksum(&mut pkt).is_err() {
        return Vec::new();
    }

    let addr = PacketAddr::outbound();
    let Ok(view) = PacketView::parse(&pkt, &addr) else {
        return Vec::new();
    };
    let plan = strategy.apply(&view);
    plan.fake_packets.into_iter().map(|p| p.bytes).collect()
}

/// Overwrite IPv4 TTL on synthesized raw packets and repair the IPv4 header
/// checksum (leaving TCP checksum intact, including intentional `badsum`).
pub fn apply_ipv4_ttl_override(pkts: &mut [Vec<u8>], ttl: u8) {
    for pkt in pkts {
        if pkt.len() >= 20 {
            pkt[8] = ttl;
            let _ = fix_ipv4_checksum(pkt);
        }
    }
}

/// Synthesize fake TLS IPv4/TCP decoy packets with exact `seq = our_seq` (no
/// `seq_offset`), repairing TCP checksum (or intentionally corrupting it when
/// `badsum` is `true` while keeping the IPv4 header checksum valid).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_fake_tls_packets_exact_seq(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    client_hello: &[u8],
    strategy: &Strategy,
    tcp_ts: Option<(u32, u32)>,
    badsum: bool,
) -> Vec<Vec<u8>> {
    let mut fakes = build_fake_tls_packets(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        client_hello,
        strategy,
        tcp_ts,
    );
    for pkt in &mut fakes {
        if pkt.len() >= 40 {
            pkt[24..28].copy_from_slice(&seq.to_be_bytes());
            let _ = fix_tcp_checksum(pkt);
            if badsum {
                pkt[37] ^= 0x01;
            }
        }
    }
    fakes
}

/// Extract destination IPv4 address from a raw IPv4 header (or `None`).
#[must_use]
pub fn ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

/// Create a fresh bounded `FlowTable` for diagnostics / tests.
#[must_use]
pub fn new_flow_table() -> FlowTable {
    FlowTable::new(FlowTableConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let hdr_sum = ipv4_header_checksum(&pkt).unwrap();
        pkt[10..12].copy_from_slice(&hdr_sum.to_be_bytes());
        pkt
    }

    #[test]
    fn rewrite_src_ipv4_udp_ignores_trailing_padding() {
        let orig_src = Ipv4Addr::new(198, 18, 250, 1);
        let new_src = Ipv4Addr::new(192, 0, 2, 10);
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        let unpadded = build_ipv4_udp(orig_src, dst, 54321, 53, b"dns!");
        let expected = rewrite_src_ipv4(&unpadded, new_src).unwrap();

        let mut padded = unpadded.clone();
        padded.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let new_total = padded.len() as u16;
        padded[2..4].copy_from_slice(&new_total.to_be_bytes());
        let hdr_sum = ipv4_header_checksum(&padded).unwrap();
        padded[10..12].copy_from_slice(&hdr_sum.to_be_bytes());

        let rewritten = rewrite_src_ipv4(&padded, new_src).unwrap();
        assert_eq!(checksum16(&rewritten[..20]), 0xffff);
        assert_eq!(&rewritten[26..28], &expected[26..28]);
        assert_eq!(&rewritten[padded.len() - 4..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn build_fake_tls_packets_emits_two_fakes_with_ttl8_and_seq_offset() {
        let sni = b"example.com";
        let list_len = (1 + 2 + sni.len()) as u16;
        let ext_len = 2 + list_len;
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let record_len = (4 + hs_len) as u16;
        let mut hello = Vec::with_capacity(5 + 4 + hs_len);
        hello.extend_from_slice(&[0x16, 0x03, 0x01]);
        hello.extend_from_slice(&record_len.to_be_bytes());
        hello.push(0x01);
        hello.push(((hs_len >> 16) & 0xff) as u8);
        hello.push(((hs_len >> 8) & 0xff) as u8);
        hello.push((hs_len & 0xff) as u8);
        hello.extend_from_slice(&body);

        let src_ip = Ipv4Addr::new(192, 0, 2, 10);
        let dst_ip = Ipv4Addr::new(203, 0, 113, 5);
        let seq = 10_000u32;
        let ack = 20_000u32;

        for name in ["fake_tls", "fake_tls_sni"] {
            let strategy = Tier1Adaptive::build_strategy(name).unwrap();
            let mut fakes = build_fake_tls_packets(
                src_ip, dst_ip, 54321, 443, seq, ack, &hello, &strategy, None,
            );
            assert_eq!(fakes.len(), 2, "expected 2 fake packets for {name}");
            for fake in &fakes {
                assert_eq!(fake[8], 8, "expected TTL=8 for {name}");
                let fake_len = (fake.len() - 40) as u32;
                let fake_seq = u32::from_be_bytes([fake[24], fake[25], fake[26], fake[27]]);
                assert_eq!(
                    fake_seq,
                    seq.wrapping_sub(fake_len.wrapping_add(1).wrapping_add(1000)),
                    "expected fake seq behind real seq by fake_len+1+1000 for {name}"
                );
                assert_eq!(
                    checksum16(&fake[..20]),
                    0xffff,
                    "valid IPv4 cksum for {name}"
                );
            }
            apply_ipv4_ttl_override(&mut fakes, 64);
            for fake in &fakes {
                assert_eq!(fake[8], 64, "expected overridden TTL=64 for {name}");
                assert_eq!(
                    checksum16(&fake[..20]),
                    0xffff,
                    "valid IPv4 cksum after TTL override for {name}"
                );
            }
        }

        // With RFC 7323 Timestamps option, data_offset is 8 (32-byte TCP header).
        let ts_strat = Tier1Adaptive::build_strategy("fake_tls_sni").unwrap();
        let ts_fakes = build_fake_tls_packets(
            src_ip,
            dst_ip,
            54321,
            443,
            seq,
            ack,
            &hello,
            &ts_strat,
            Some((111, 222)),
        );
        assert_eq!(ts_fakes.len(), 2);
        for fake in &ts_fakes {
            assert_eq!(fake[32], 0x80, "expected data_offset=8 with TCP timestamps");
            assert_eq!(&fake[40..44], &[1, 1, 8, 10]);
            assert_eq!(checksum16(&fake[..20]), 0xffff);
            let actual_tcp = u16::from_be_bytes([fake[36], fake[37]]);
            assert_eq!(
                adpi_packet::checksum::tcp_checksum(fake).unwrap(),
                actual_tcp
            );
        }

        // Non-TLS and direct return empty.
        let fake_strat = Tier1Adaptive::build_strategy("fake_tls").unwrap();
        assert!(build_fake_tls_packets(
            src_ip,
            dst_ip,
            54321,
            443,
            seq,
            ack,
            b"GET / HTTP/1.1",
            &fake_strat,
            None,
        )
        .is_empty());
        let direct_strat = Tier1Adaptive::build_strategy("direct").unwrap();
        assert!(build_fake_tls_packets(
            src_ip,
            dst_ip,
            54321,
            443,
            seq,
            ack,
            &hello,
            &direct_strat,
            None,
        )
        .is_empty());
    }

    #[test]
    fn build_fake_tls_packets_exact_seq_rewrites_seq_and_checksum() {
        let sni = b"discord.com";
        let list_len = (1 + 2 + sni.len()) as u16;
        let ext_len = 2 + list_len;
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let record_len = (4 + hs_len) as u16;
        let mut hello = Vec::with_capacity(5 + 4 + hs_len);
        hello.extend_from_slice(&[0x16, 0x03, 0x01]);
        hello.extend_from_slice(&record_len.to_be_bytes());
        hello.push(0x01);
        hello.push(((hs_len >> 16) & 0xff) as u8);
        hello.push(((hs_len >> 8) & 0xff) as u8);
        hello.push((hs_len & 0xff) as u8);
        hello.extend_from_slice(&body);

        let src_ip = Ipv4Addr::new(192, 0, 2, 10);
        let dst_ip = Ipv4Addr::new(203, 0, 113, 5);
        let seq = 42_000u32;
        let ack = 99_000u32;
        let strat = Tier1Adaptive::build_fake_tls_sni_with_ttl(7).unwrap();

        let good = build_fake_tls_packets_exact_seq(
            src_ip, dst_ip, 54321, 443, seq, ack, &hello, &strat, None, false,
        );
        assert_eq!(good.len(), 2);
        for pkt in &good {
            assert_eq!(pkt[8], 7);
            assert_eq!(
                u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
                seq
            );
            assert_eq!(checksum16(&pkt[..20]), 0xffff);
            let actual_tcp = u16::from_be_bytes([pkt[36], pkt[37]]);
            assert_eq!(
                adpi_packet::checksum::tcp_checksum(pkt).unwrap(),
                actual_tcp
            );
        }

        let bad = build_fake_tls_packets_exact_seq(
            src_ip, dst_ip, 54321, 443, seq, ack, &hello, &strat, None, true,
        );
        assert_eq!(bad.len(), 2);
        for pkt in &bad {
            assert_eq!(pkt[8], 7);
            assert_eq!(
                u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
                seq
            );
            assert_eq!(checksum16(&pkt[..20]), 0xffff);
            let actual_tcp = u16::from_be_bytes([pkt[36], pkt[37]]);
            assert_ne!(
                adpi_packet::checksum::tcp_checksum(pkt).unwrap(),
                actual_tcp
            );
        }
    }

    #[test]
    fn host_adaptive_fails_over_across_retries_regardless_of_ip() {
        let mut adaptive = Tier1HostAdaptive::new();
        let t0 = Duration::from_secs(1);

        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0),
            "fake_tls_sni"
        );
        adaptive.record_outcome("discord.com", "fake_tls_sni", false, t0);
        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0 + Duration::from_secs(1)),
            "fake_tls_ttl64"
        );
        adaptive.record_outcome(
            "discord.com",
            "fake_tls_ttl64",
            false,
            t0 + Duration::from_secs(1),
        );
        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0 + Duration::from_secs(2)),
            "fake_tls_md5"
        );
        adaptive.record_outcome(
            "discord.com",
            "fake_tls_md5",
            false,
            t0 + Duration::from_secs(2),
        );
        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0 + Duration::from_secs(3)),
            "fake_tls_autottl"
        );
        // Unrelated host still starts at the top candidate.
        assert_eq!(
            adaptive.select_tcp_strategy("x.com", t0 + Duration::from_secs(3)),
            "fake_tls_sni"
        );
    }

    #[test]
    fn ip_health_table_ranks_healthy_before_degraded_and_recovers() {
        let mut health = IpHealthTable::new();
        let ip1 = Ipv4Addr::new(203, 0, 113, 1);
        let ip2 = Ipv4Addr::new(203, 0, 113, 2);
        let ip3 = Ipv4Addr::new(203, 0, 113, 3);
        let t0 = Duration::from_secs(10);

        // Initially all healthy; original order preserved.
        assert_eq!(
            health.rank_candidates(&[ip1, ip2, ip3], t0),
            vec![ip1, ip2, ip3]
        );
        assert!(!health.is_degraded(ip1, t0));

        // Mark ip1 failed; it moves to the back while healthy IPs keep order.
        health.mark_failed(ip1, t0);
        assert!(health.is_degraded(ip1, t0 + Duration::from_secs(1)));
        assert_eq!(
            health.rank_candidates(&[ip1, ip2, ip3], t0 + Duration::from_secs(1)),
            vec![ip2, ip3, ip1]
        );

        // mark_ok clears degradation immediately.
        health.mark_ok(ip1);
        assert!(!health.is_degraded(ip1, t0 + Duration::from_secs(2)));
        assert_eq!(
            health.rank_candidates(&[ip1, ip2, ip3], t0 + Duration::from_secs(2)),
            vec![ip1, ip2, ip3]
        );

        // Cooldown expiry restores ranking without mark_ok.
        health.mark_failed(ip2, t0);
        assert!(health.is_degraded(ip2, t0 + IP_COOLDOWN - Duration::from_secs(1)));
        assert!(!health.is_degraded(ip2, t0 + IP_COOLDOWN));
        assert_eq!(
            health.rank_candidates(&[ip1, ip2, ip3], t0 + IP_COOLDOWN),
            vec![ip1, ip2, ip3]
        );

        // Bounded cap evicts oldest entries when full.
        let mut bounded = IpHealthTable::new();
        for i in 0..MAX_ADAPTIVE_DESTINATIONS {
            let ip = Ipv4Addr::new(198, 51, ((i / 256) & 0xff) as u8, (i & 0xff) as u8);
            bounded.mark_failed(ip, Duration::from_secs(i as u64 + 1));
        }
        assert_eq!(bounded.failed_at.len(), MAX_ADAPTIVE_DESTINATIONS);
        let newest = Ipv4Addr::new(203, 0, 113, 99);
        bounded.mark_failed(newest, Duration::from_secs(2000));
        assert!(bounded.failed_at.len() <= MAX_ADAPTIVE_DESTINATIONS);
        assert!(bounded.is_degraded(newest, Duration::from_secs(2000)));
    }

    #[test]
    fn ip_health_table_merges_remembered_healthy_ip_ahead_of_degraded() {
        let mut health = IpHealthTable::new();
        let degraded = Ipv4Addr::new(162, 159, 140, 229);
        let healthy = Ipv4Addr::new(172, 66, 0, 227);
        let now = Duration::from_secs(10);

        health.mark_failed(degraded, now);
        health.remember_host_ip("x.com", healthy);

        assert_eq!(
            health.merge_and_rank("x.com", &[degraded], now),
            vec![healthy, degraded]
        );
    }

    #[test]
    fn dns_cache_hit_ttl_invalidate_and_cap() {
        let mut cache = DnsCache::new();
        let ip1 = Ipv4Addr::new(203, 0, 113, 10);
        let ip2 = Ipv4Addr::new(203, 0, 113, 11);
        let t0 = Duration::from_secs(5);

        cache.insert("Example.COM", vec![ip1, ip2], t0);
        assert_eq!(
            cache.get("example.com", t0 + Duration::from_secs(10)),
            Some(vec![ip1, ip2])
        );
        // Expires at TTL boundary.
        assert_eq!(cache.get("example.com", t0 + DNS_CACHE_TTL), None);

        // Explicit invalidation removes entry before TTL.
        cache.insert("discord.com", vec![ip1], t0);
        assert_eq!(cache.get("discord.com", t0), Some(vec![ip1]));
        cache.invalidate("DISCORD.COM");
        assert_eq!(cache.get("discord.com", t0), None);

        // Cap evicts expired/oldest entries.
        let mut bounded = DnsCache::new();
        for i in 0..DNS_CACHE_MAX_HOSTS {
            let host = format!("h{i}.example");
            bounded.insert(
                &host,
                vec![Ipv4Addr::new(
                    198,
                    51,
                    ((i / 256) & 0xff) as u8,
                    (i & 0xff) as u8,
                )],
                Duration::from_secs(100 + i as u64),
            );
        }
        assert_eq!(bounded.entries.len(), DNS_CACHE_MAX_HOSTS);
        bounded.insert("newest.example", vec![ip2], Duration::from_secs(1000));
        assert!(bounded.entries.len() <= DNS_CACHE_MAX_HOSTS);
        assert_eq!(
            bounded.get("newest.example", Duration::from_secs(1000)),
            Some(vec![ip2])
        );
    }

    #[test]
    fn dns_cache_insert_with_ttl_respects_pinned_and_default_ttls() {
        let mut cache = DnsCache::new();
        let ip_default = Ipv4Addr::new(203, 0, 113, 20);
        let ip_pinned = Ipv4Addr::new(203, 0, 113, 21);
        let t0 = Duration::from_secs(10);

        cache.insert("regular.example", vec![ip_default], t0);
        cache.insert_with_ttl("pinned.example", vec![ip_pinned], PINNED_DNS_CACHE_TTL, t0);

        // Regular entry expires at 60s; pinned entry stays alive past 60s.
        assert_eq!(cache.get("regular.example", t0 + DNS_CACHE_TTL), None);
        assert_eq!(
            cache.get("pinned.example", t0 + Duration::from_secs(120)),
            Some(vec![ip_pinned])
        );
        // Pinned entry expires at 600s.
        assert_eq!(
            cache.get("pinned.example", t0 + Duration::from_secs(599)),
            Some(vec![ip_pinned])
        );
        assert_eq!(cache.get("pinned.example", t0 + PINNED_DNS_CACHE_TTL), None);
    }

    #[test]
    fn connect_first_reachable_fails_over_and_marks_degraded() {
        let health = std::sync::Mutex::new(IpHealthTable::new());
        let ip1 = Ipv4Addr::new(203, 0, 113, 1);
        let ip2 = Ipv4Addr::new(203, 0, 113, 2);
        let ip3 = Ipv4Addr::new(203, 0, 113, 3);
        let now = Duration::from_secs(20);

        let result = connect_first_reachable_with(&[ip1, ip2, ip3], &health, now, |ip| {
            if ip == ip1 {
                Err("refused")
            } else {
                Ok(ip.octets()[3])
            }
        });

        assert_eq!(result, Some((ip2, 2, vec![ip2, ip3])));
        let h = health.lock().unwrap();
        assert!(h.is_degraded(ip1, now));
        assert!(!h.is_degraded(ip2, now));
        assert!(!h.is_degraded(ip3, now));
    }

    #[test]
    fn learned_strategies_roundtrip_respects_ttl_and_subnet() {
        let dir =
            std::env::temp_dir().join(format!("adpi-tier1-learned-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("tier1-learned.json");
        let now_unix = 1_735_000_000u64;
        let t0 = Duration::from_secs(1);

        let mut saver = Tier1HostAdaptive::with_subnet("192.168.1.0/24".to_owned());
        assert!(saver.record_outcome_with_wall_time(
            "secret.example.com",
            "fake_tls_md5",
            true,
            t0,
            now_unix,
        ));
        assert!(saver.record_outcome_with_wall_time(
            "expired.example.com",
            "tls_record_split",
            true,
            t0,
            now_unix - LEARNED_TTL_SECS - 1,
        ));
        saver.save_to_file(&path, now_unix).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("secret.example.com"));
        assert!(!content.contains("expired.example.com"));
        assert!(content.contains(&fnv1a_64_hex("192.168.1.0/24", "SECRET.EXAMPLE.COM")));

        // Same subnet restores preferred strategy.
        let mut same = Tier1HostAdaptive::with_subnet("192.168.1.0/24".to_owned());
        assert_eq!(same.load_from_file(&path, now_unix), 1);
        assert_eq!(
            same.select_tcp_strategy("secret.example.com", t0),
            "fake_tls_md5"
        );
        // Expired entry is ignored even when checked at a later timestamp.
        let mut later = Tier1HostAdaptive::with_subnet("192.168.1.0/24".to_owned());
        assert_eq!(
            later.load_from_file(&path, now_unix + LEARNED_TTL_SECS + 1),
            0
        );

        // Different subnet loads 0 entries.
        let mut other = Tier1HostAdaptive::with_subnet("10.0.0.0/24".to_owned());
        assert_eq!(other.load_from_file(&path, now_unix), 0);
        assert_eq!(
            other.select_tcp_strategy("secret.example.com", t0),
            "fake_tls_sni"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preferred_strategy_falls_back_on_failure() {
        let mut adaptive = Tier1HostAdaptive::with_subnet("192.168.1.0/24".to_owned());
        let t0 = Duration::from_secs(1);
        let now_unix = 1_735_000_000u64;

        assert!(adaptive.record_outcome_with_wall_time(
            "discord.com",
            "fake_tls_md5",
            true,
            t0,
            now_unix,
        ));
        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0),
            "fake_tls_md5"
        );

        // Recording failure for the preferred strategy removes it from preferred.
        assert!(adaptive.record_outcome_with_wall_time(
            "discord.com",
            "fake_tls_md5",
            false,
            t0 + Duration::from_secs(1),
            now_unix + 1,
        ));
        assert_eq!(
            adaptive.select_tcp_strategy("discord.com", t0 + Duration::from_secs(2)),
            "fake_tls_sni"
        );
    }

    #[test]
    fn switch_subnet_clears_state_and_loads_new_subnet() {
        let dir = std::env::temp_dir().join(format!(
            "adpi-tier1-switch-subnet-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("learned.json");
        let now_unix = 1_735_000_000u64;
        let t0 = Duration::from_secs(10);

        let mut subnet_b = Tier1HostAdaptive::with_subnet("10.0.0.0/24".to_owned());
        assert!(subnet_b.record_outcome_with_wall_time(
            "example.org",
            "fake_tls_ttl64",
            true,
            t0,
            now_unix,
        ));
        subnet_b.save_to_file(&path, now_unix).unwrap();

        let mut adaptive = Tier1HostAdaptive::with_subnet("192.168.1.0/24".to_owned());
        assert!(adaptive.record_outcome_with_wall_time(
            "example.com",
            "fake_tls_md5",
            true,
            t0,
            now_unix,
        ));
        assert_eq!(
            adaptive.select_tcp_strategy("example.com", t0),
            "fake_tls_md5"
        );

        let loaded = adaptive.switch_subnet("10.0.0.0/24".to_owned(), Some(&path), now_unix);
        assert_eq!(loaded, 1);
        assert_eq!(
            adaptive.select_tcp_strategy("example.com", t0),
            "fake_tls_sni"
        );
        assert_eq!(
            adaptive.select_tcp_strategy("example.org", t0),
            "fake_tls_ttl64"
        );

        let cleared = adaptive.switch_subnet("172.16.0.0/24".to_owned(), None, now_unix);
        assert_eq!(cleared, 0);
        assert_eq!(
            adaptive.select_tcp_strategy("example.org", t0),
            "fake_tls_sni"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_udp_ipv4(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = UDP_MIN_HEADER_LEN + payload.len();
        let total_len = IPV4_MIN_HEADER_LEN + udp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let _ = fix_ipv4_checksum(&mut pkt);
        pkt
    }

    #[test]
    fn passive_voice_fake_detects_discord_discovery_and_blocks_low_ttl_loop() {
        let src_ip = Ipv4Addr::new(192, 168, 1, 50);
        let dst_ip = Ipv4Addr::new(203, 0, 113, 42);
        let dns_ips = [Ipv4Addr::new(1, 1, 1, 1)];
        let mut discovery = vec![0u8; 74];
        discovery[0] = 0x00;
        discovery[1] = 0x01;
        discovery[2] = 0x00;
        discovery[3] = 0x46;

        let pkt = make_udp_ipv4(src_ip, dst_ip, 51234, 50012, 64, &discovery);
        let (out_dst, out_src_port, out_dst_port, fakes, orig) =
            build_passive_voice_fake_burst(&pkt, src_ip, &dns_ips).expect("burst");
        assert_eq!(out_dst, dst_ip);
        assert_eq!(out_src_port, 51234);
        assert_eq!(out_dst_port, 50012);
        assert_eq!(fakes.len(), usize::from(VOICE_FAKE_REPEATS));
        for fake in &fakes {
            assert_eq!(fake[8], VOICE_FAKE_TTL);
        }
        assert_eq!(orig[8], 63);
        assert_eq!(orig.len(), pkt.len());

        let low_ttl = make_udp_ipv4(src_ip, dst_ip, 51234, 50012, 8, &discovery);
        assert!(build_passive_voice_fake_burst(&low_ttl, src_ip, &dns_ips).is_none());

        let lan = make_udp_ipv4(
            src_ip,
            Ipv4Addr::new(192, 168, 0, 1),
            51234,
            50012,
            64,
            &discovery,
        );
        assert!(build_passive_voice_fake_burst(&lan, src_ip, &dns_ips).is_none());

        let non_discovery = vec![0xaa_u8; 74];
        let media = make_udp_ipv4(src_ip, dst_ip, 51234, 50012, 64, &non_discovery);
        assert!(build_passive_voice_fake_burst(&media, src_ip, &dns_ips).is_none());
    }

    #[test]
    fn voice_fake_tracker_enforces_cooldown_and_cap() {
        let mut tracker = VoiceFakeTracker::new();
        let dst = Ipv4Addr::new(203, 0, 113, 10);
        let t0 = Duration::from_secs(10);

        assert!(tracker.should_inject(50000, dst, 50012, t0));
        assert!(!tracker.should_inject(50000, dst, 50012, t0 + Duration::from_millis(999)));
        assert!(tracker.should_inject(50000, dst, 50012, t0 + Duration::from_millis(1000)));

        tracker.clear();
        for i in 0..VOICE_FAKE_MAX_FLOWS {
            assert!(tracker.should_inject(
                40000 + i as u16,
                dst,
                50012,
                t0 + Duration::from_millis(i as u64),
            ));
        }
        assert_eq!(tracker.flows.len(), VOICE_FAKE_MAX_FLOWS);
        // Inserting one more within cooldown evicts the oldest entry (port 40000).
        assert!(tracker.should_inject(60000, dst, 50012, t0 + Duration::from_millis(300)));
        assert_eq!(tracker.flows.len(), VOICE_FAKE_MAX_FLOWS);
        assert!(!tracker.flows.contains_key(&(40000, dst, 50012)));
        assert!(tracker.flows.contains_key(&(60000, dst, 50012)));
    }
}
