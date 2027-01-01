//! Versioned TOML documents for service, domain and strategy configuration.
//!
//! The configuration documents share one schema version. Parsing is strict: every
//! struct denies unknown fields so a typo cannot silently fall back to a
//! default. Missing sections take the safe defaults implemented by
//! ServiceConfig::default; fields inside a present section remain required
//! unless that field explicitly declares a serde default.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use adpi_model::{DomainName, Ipv4Cidr, StrategyId};
use serde::{Deserialize, Serialize};

use crate::migrate::migrate_service_toml;
use crate::{check_file_version, ConfigError, ConfigResult, ConfigWarning};

/// Schema version understood by this build.
pub const SCHEMA_VERSION: u32 = 1;

/// Logical name of the service document.
pub const SERVICE_FILE: &str = "service.toml";

/// Logical name of the domain rules document.
pub const DOMAINS_FILE: &str = "domains.toml";

/// Logical name of the optional local domain rules document.
pub const DOMAINS_USER_FILE: &str = "domains.user.toml";

/// Logical name of the strategy catalog document.
pub const STRATEGIES_FILE: &str = "strategies.toml";

/// TCP ports captured in the MVP.
pub const MVP_TCP_PORTS: [u16; 2] = [80, 443];

/// Optional TCP ports used by Discord.
pub const DISCORD_OPTIONAL_TCP_PORTS: [u16; 5] = [2053, 2083, 2087, 2096, 8443];

/// All TCP ports permitted in `filter.ports` (MVP defaults plus optional Discord ports).
pub const ALLOWED_TCP_PORTS: [u16; 7] = [80, 443, 2053, 2083, 2087, 2096, 8443];

/// Service-wide configuration loaded from service.toml.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Schema version of this document.
    pub version: u32,
    /// Packet capture filter.
    #[serde(default)]
    pub filter: FilterConfig,
    /// Opt-in UDP/QUIC capture and fake Initial settings.
    ///
    /// A default section is omitted from persisted snapshots so a build
    /// without QUIC support can still read a snapshot written here, which
    /// keeps rollback to a pre-QUIC binary possible.
    #[serde(default, skip_serializing_if = "quic_is_default")]
    pub quic: QuicConfig,
    /// Discord voice UDP fake settings.
    ///
    /// A default section is omitted from persisted snapshots, so a build
    /// without voice support can still read one written here.
    #[serde(default, skip_serializing_if = "voice_is_default")]
    pub voice: VoiceConfig,
    /// Opt-in hosts pin for names the provider's resolver hijacks.
    ///
    /// A default section is omitted from persisted snapshots, so a build
    /// without hosts pinning can still read one written here.
    #[serde(default, skip_serializing_if = "dns_pin_is_default")]
    pub dns_pin: DnsPinConfig,
    /// Capture queue sizing.
    #[serde(default)]
    pub queue: QueueConfig,
    /// Operational limits and service policy.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Passive self-tuning for allowlist rules.
    ///
    /// The section is input-only and never written to a snapshot. An explicit
    /// off is encoded in the legacy `[limits]` switch, so a rollback to a build
    /// without this section keeps parsing and keeps the feature disabled.
    #[serde(default, skip_serializing)]
    pub learning: LearningConfig,
    /// Provenance of the resolved passive-failover switch, captured by
    /// `resolve_learning` before the `[learning]` section is normalised away.
    ///
    /// It is never persisted: snapshots stay byte-compatible and an older
    /// snapshot without the field still loads (the field then re-derives
    /// from the legacy `[limits]` key). A snapshot-loaded bundle therefore
    /// reports a `[learning]` kill switch as the `[limits]` source.
    #[serde(default, skip)]
    pub learning_provenance: Option<LearningProvenance>,
    /// Circuit breaker thresholds.
    #[serde(default)]
    pub breaker: BreakerConfig,
}

impl PartialEq for ServiceConfig {
    fn eq(&self, other: &Self) -> bool {
        // `learning_provenance` is deliberately excluded: it is never
        // persisted, and the snapshot-derived provenance (limits/default)
        // must compare equal to the source-derived one (learning) so that
        // re-applying an unchanged configuration stays a no-op.
        self.version == other.version
            && self.filter == other.filter
            && self.quic == other.quic
            && self.voice == other.voice
            && self.dns_pin == other.dns_pin
            && self.queue == other.queue
            && self.limits == other.limits
            && self.learning == other.learning
            && self.breaker == other.breaker
    }
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            version: SCHEMA_VERSION,
            filter: FilterConfig::default(),
            quic: QuicConfig::default(),
            voice: VoiceConfig::default(),
            dns_pin: DnsPinConfig::default(),
            queue: QueueConfig::default(),
            limits: LimitsConfig::default(),
            learning: LearningConfig::default(),
            learning_provenance: None,
            breaker: BreakerConfig::default(),
        }
    }
}

/// Returns true when the QUIC section holds no operator settings.
fn quic_is_default(quic: &QuicConfig) -> bool {
    !quic.enabled && quic.fake.is_none() && quic.fragment_bytes == 0
}

/// Returns true when the voice section holds no operator settings.
fn voice_is_default(voice: &VoiceConfig) -> bool {
    !voice.enabled && voice.fake.is_none() && voice.udplen_increment.is_none()
}

/// Returns true when the hosts pin section holds no operator settings.
fn dns_pin_is_default(pin: &DnsPinConfig) -> bool {
    !pin.enabled
        && pin.hosts.is_empty()
        && pin.refresh_seconds == 0
        && !pin.auto
        && pin.static_hosts.is_empty()
        && pin.verify
}

/// Returns true for an optional boolean that is still off.
///
/// A default switch is omitted from persisted snapshots so a build that does
/// not know the field can still read them, which keeps rollback possible.
fn is_false(value: &bool) -> bool {
    !*value
}

/// Packet capture filter.
///
/// The MVP captures outbound IPv4 TCP and, for the voice contour, outbound
/// IPv4 UDP on the Discord voice ports; the remaining switches exist so
/// validation can reject an attempt to widen the filter. The Windows adapter
/// narrows the generated WinDivert filter to outbound, non-loopback and
/// non-impostor packets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterConfig {
    /// Whether IPv4 traffic is captured.
    pub ipv4: bool,
    /// Whether IPv6 traffic is captured.
    pub ipv6: bool,
    /// Whether TCP traffic is captured.
    pub tcp: bool,
    /// Whether UDP traffic is captured.
    pub udp: bool,
    /// Whether QUIC traffic is captured.
    pub quic: bool,
    /// Whether inbound capture also requires payload or a control flag.
    ///
    /// Off by default: the inbound branch then keeps every server ACK, which
    /// is the pre-opt-in behaviour. When on, the inbound clause additionally
    /// requires `tcp.PayloadLength > 0 or tcp.Syn or tcp.Rst or tcp.Fin`, so a
    /// pure ACK stays in the driver. The setting is only meaningful for IPv4
    /// TCP capture and changes nothing else in the filter.
    #[serde(default, skip_serializing_if = "is_false")]
    pub narrow_inbound: bool,
    /// Whether to drop inbound TCP RST packets classified as DPI-injected.
    ///
    /// Off by default (pure observer fail-open). When enabled, an inbound TCP
    /// RST on a classified IPv4 flow whose TTL proves an on-path injector (at
    /// least 5 hops closer than the flow's SYN-ACK and not local) is discarded
    /// instead of forwarded, allowing the real server's reply to complete the
    /// connection.
    #[serde(default, skip_serializing_if = "is_false")]
    pub drop_injected_rst: bool,
    /// TCP destination ports included in the filter.
    pub ports: Vec<u16>,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            ipv4: true,
            ipv6: false,
            tcp: true,
            udp: false,
            quic: false,
            narrow_inbound: false,
            drop_injected_rst: false,
            ports: MVP_TCP_PORTS.to_vec(),
        }
    }
}

/// Opt-in UDP/QUIC capture and fake Initial settings.
///
/// The section is absent from the shipped document, so QUIC capture stays off.
/// Both filter switches and this section must agree before capture is enabled;
/// no combination turns QUIC on by itself.
/// Action taken when a captured QUIC Initial matches an allowlisted domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicMode {
    /// Inject fake Initial datagrams (and optionally fragment the real one).
    #[default]
    Fake,
    /// Silently drop allowlisted QUIC Initial datagrams so browsers fall back to TCP.
    Drop,
    /// Drop allowlisted QUIC Initial datagrams and inject an inbound ICMPv4 Port Unreachable.
    IcmpUnreachable,
}

/// Alias for per-domain QUIC action overrides (`fake`, `drop`, or `icmp_unreachable`).
pub type QuicAction = QuicMode;

/// QUIC/UDP bypass configuration (`[quic]` section in `service.toml`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicConfig {
    /// Whether the UDP/QUIC branch participates in capture and transformation.
    #[serde(default)]
    pub enabled: bool,
    /// Action taken on allowlisted QUIC Initial datagrams (`fake`, `drop`, or `icmp_unreachable`).
    #[serde(default)]
    pub mode: QuicMode,
    /// Fake Initial parameters; required when `enabled` is true and `mode` is `fake`.
    #[serde(default)]
    pub fake: Option<QuicFakeConfig>,
    /// Split an outbound Initial into two IPv4 fragments at this many bytes of
    /// the UDP payload before delivering it.
    ///
    /// Zero disables fragmentation. Any other value must be a multiple of
    /// eight inside `QUIC_FRAGMENT_MIN_BYTES..=QUIC_FRAGMENT_MAX_BYTES`;
    /// validation rejects every other value. A datagram that cannot be split
    /// is delivered whole.
    #[serde(default)]
    pub fragment_bytes: u32,
    /// Emit rate-limited synthetic ICMPv4 Port Unreachable when a non-voice
    /// QUIC/UDP flow goes silent after repeated outbound packets (`udp_silence`).
    #[serde(default)]
    pub udp_silence_icmp: bool,
}

/// Fake QUIC Initial parameters from the opt-in quic section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicFakeConfig {
    /// Decoy server name placed in the fake ClientHello.
    pub fake_host: String,
    /// TTL of every fake datagram, 1..=8.
    #[serde(default = "default_quic_ttl")]
    pub ttl: u32,
    /// Number of identical fake copies, 1..=8.
    #[serde(default = "default_quic_repeats")]
    pub repeats: u32,
}

/// Default TTL of a fake QUIC Initial.
fn default_quic_ttl() -> u32 {
    3
}

/// Default number of fake QUIC Initial copies.
fn default_quic_repeats() -> u32 {
    1
}

/// Smallest accepted QUIC Initial split position, in bytes of the UDP payload.
pub const QUIC_FRAGMENT_MIN_BYTES: u32 = 8;

/// Largest accepted QUIC Initial split position, in bytes of the UDP payload.
pub const QUIC_FRAGMENT_MAX_BYTES: u32 = 1_400;

/// Multiplicity an accepted split position must keep.
pub(crate) const QUIC_FRAGMENT_UNIT_BYTES: u32 = 8;

/// Maximum accepted TTL of a fake QUIC Initial.
pub const QUIC_FAKE_MAX_TTL: u32 = 8;

/// Maximum accepted number of fake QUIC Initial copies.
pub const QUIC_FAKE_MAX_REPEATS: u32 = 8;

/// Returns true only when QUIC capture, transformation and the fake profile are
/// all fully enabled.
///
/// This is the single predicate shared by the WinDivert filter builder and the
/// runtime policy builder. It requires IPv4, both transport switches and a
/// complete fake section with a parseable host and in-range TTL and repeat
/// count, so no partial configuration widens capture or leaves capture on
/// while the pipeline has no QUIC settings.
#[must_use]
pub fn quic_capture_enabled(service: &ServiceConfig) -> bool {
    let filter = &service.filter;
    if !service.quic.enabled || !filter.ipv4 || filter.ipv6 || !filter.udp || !filter.quic {
        return false;
    }
    if matches!(
        service.quic.mode,
        QuicMode::Drop | QuicMode::IcmpUnreachable
    ) {
        return true;
    }
    let Some(fake) = service.quic.fake.as_ref() else {
        return false;
    };
    DomainName::parse(&fake.fake_host).is_ok()
        && (1..=QUIC_FAKE_MAX_TTL).contains(&fake.ttl)
        && (1..=QUIC_FAKE_MAX_REPEATS).contains(&fake.repeats)
}

/// Discord voice UDP fake settings.
///
/// The shipped document enables the section alongside `filter.udp = true`;
/// disabling voice requires removing both. The port ranges are protocol
/// constants, not policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceConfig {
    /// Whether the voice UDP branch participates in capture and transformation.
    #[serde(default)]
    pub enabled: bool,
    /// Fake burst parameters; required when enabled is true.
    #[serde(default)]
    pub fake: Option<VoiceFakeConfig>,
    /// Optional UDP payload padding increment (in bytes, 2..=64) applied to
    /// outbound voice discovery datagrams after the fake burst.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udplen_increment: Option<usize>,
}

/// Payload mode for the voice/RakNet fake burst.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceFakeMode {
    /// Emit `repeats` decoy QUIC v1 Initial datagrams.
    #[default]
    QuicInitial,
    /// Emit `VOICE_PRE_PAYLOAD` followed by `repeats` pairs of junk datagrams.
    PreJunk,
}

impl VoiceFakeMode {
    /// Returns true when the mode is the default (`quic_initial`).
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::QuicInitial)
    }
}

/// Fake burst parameters from the voice section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceFakeConfig {
    /// TTL of every fake datagram; zero keeps the captured packet TTL.
    #[serde(default = "default_voice_ttl")]
    pub ttl: u32,
    /// Number of fake datagrams sent before one real packet, 1..=8.
    #[serde(default = "default_voice_repeats")]
    pub repeats: u32,
    /// Fake burst payload mode (`quic_initial` or `pre_junk`).
    #[serde(default, skip_serializing_if = "VoiceFakeMode::is_default")]
    pub mode: VoiceFakeMode,
    /// Optional delay in milliseconds after a `pre_junk` burst (0..=50).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub delay_ms: u32,
}

impl Default for VoiceFakeConfig {
    fn default() -> Self {
        Self {
            ttl: default_voice_ttl(),
            repeats: default_voice_repeats(),
            mode: VoiceFakeMode::QuicInitial,
            delay_ms: 0,
        }
    }
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// Default TTL of a fake voice datagram; zero keeps the captured TTL.
fn default_voice_ttl() -> u32 {
    0
}

/// Default number of fake voice datagrams.
fn default_voice_repeats() -> u32 {
    6
}

/// Maximum accepted TTL of a fake voice datagram; zero keeps the captured TTL.
pub const VOICE_FAKE_MAX_TTL: u32 = 255;

/// Maximum accepted number of fake voice datagrams.
pub const VOICE_FAKE_MAX_REPEATS: u32 = 8;

/// Maximum accepted delay in milliseconds after a `pre_junk` voice burst.
pub const VOICE_FAKE_MAX_DELAY_MS: u32 = 50;

/// Opt-in hosts pin for names answered by the provider instead of the site.
///
/// Pinning rewrites one marked block in the system hosts file, so the shipped
/// document enables it only for the one name that a provider currently
/// hijacks. The service resolves every listed name through the pinned DoH
/// endpoint and pins only the names whose system answer differs from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsPinConfig {
    /// Whether the service maintains the hosts block while it runs.
    #[serde(default)]
    pub enabled: bool,
    /// Host names to check against DoH and pin when they differ.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// How often the service re-checks the listed names, in seconds.
    ///
    /// Zero keeps the one-shot startup behaviour with the 10 s and 45 s
    /// retries. A positive value keeps the block following CDN rotation and
    /// recovers from a transient DoH failure without a service restart; the
    /// accepted range is 30 seconds to one day, so a typo cannot turn the
    /// resolver into a busy loop.
    #[serde(default)]
    pub refresh_seconds: u32,
    /// Whether exact allowlist domains are added to the checked names.
    ///
    /// Off by default: automatic discovery is only safe together with the
    /// certificate probe, because a DoH answer that differs from the system one
    /// is not proof by itself that the address serves the name.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto: bool,
    /// Explicit name-to-address mappings, for a Smart DNS or pinned CDN edge.
    ///
    /// These names bypass the DoH comparison: the operator states the address
    /// on purpose. The certificate probe still applies, so a mapping that does
    /// not serve the name is removed in the same pass. The map counts towards
    /// the same eight-name limit as `[hosts]` and `[auto]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub static_hosts: BTreeMap<String, std::net::Ipv4Addr>,
    /// Whether a written pin is proven by an HTTPS request to the name.
    ///
    /// The request goes through the freshly written block, so the certificate
    /// is validated by the operating system against the real name; a pin whose
    /// address cannot complete that handshake is removed again in the same
    /// pass. On by default: it is the only check that keeps a dead or wrong
    /// CDN edge out of the block.
    #[serde(default = "verify_is_on", skip_serializing_if = "verify_is_default")]
    pub verify: bool,
}

fn verify_is_on() -> bool {
    true
}

fn verify_is_default(value: &bool) -> bool {
    *value
}

impl Default for DnsPinConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: BTreeMap::new(),
            verify: true,
        }
    }
}

/// Maximum accepted number of pinned host names.
pub const DNS_PIN_MAX_HOSTS: usize = 8;

/// Minimum accepted non-zero re-check interval.
///
/// A shorter interval would query DoH continuously for a mapping that rarely
/// changes.
pub const DNS_PIN_MIN_REFRESH_SECONDS: u32 = 30;

/// Maximum accepted re-check interval: one day.
///
/// Longer intervals are indistinguishable from the one-shot behaviour, and a
/// bound keeps a typo from parking the thread for years.
pub const DNS_PIN_MAX_REFRESH_SECONDS: u32 = 86_400;

/// Returns true only when voice capture and the fake profile are fully enabled.
///
/// Shared by the WinDivert filter builder and the runtime policy builder, so a
/// partial configuration never widens capture or leaves capture on with no
/// settings.
#[must_use]
pub fn voice_capture_enabled(service: &ServiceConfig) -> bool {
    let filter = &service.filter;
    if !service.voice.enabled || !filter.ipv4 || filter.ipv6 || !filter.udp {
        return false;
    }
    let Some(fake) = service.voice.fake.as_ref() else {
        return false;
    };
    fake.ttl <= VOICE_FAKE_MAX_TTL && (1..=VOICE_FAKE_MAX_REPEATS).contains(&fake.repeats)
}

/// Bounded capture queue configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueConfig {
    /// Maximum number of packets waiting for processing.
    ///
    /// Validation accepts 64..=65536. The Windows adapter clamps the value it
    /// passes to WinDivert to `WINDIVERT_PARAM_QUEUE_LENGTH` (32..=16384), so a
    /// larger configured capacity only raises the adapter's in-flight bound.
    pub capacity: u32,
    /// Requested packets per WinDivert receive call, capped at 64 by the adapter.
    pub batch_size: u32,
    /// Legacy setting (1..=20000). Positive values set no timer or fallback deadline.
    pub max_wait_micros: u64,
}

impl QueueConfig {
    /// Maximum number of address slots per WinDivert receive call.
    pub const MAX_BATCH_SIZE: u32 = 64;

    /// Receive slots for the Windows adapter, including unvalidated input.
    #[must_use]
    pub fn effective_batch_size(&self) -> u32 {
        if self.max_wait_micros == 0 {
            return 1;
        }
        self.batch_size.clamp(1, Self::MAX_BATCH_SIZE)
    }
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            capacity: 4096,
            batch_size: Self::MAX_BATCH_SIZE,
            max_wait_micros: 2_000,
        }
    }
}

/// Default probe budget, shared by limits parsing and Default.
fn default_max_probes_per_domain_per_hour() -> u32 {
    12
}

/// Default bound for a passive-failover handshake outcome.
fn default_passive_failover_timeout_secs() -> u32 {
    10
}

/// True for the default timeout, so an untouched config keeps rollback-safe.
fn is_default_passive_failover_timeout(value: &u32) -> bool {
    *value == default_passive_failover_timeout_secs()
}

/// Operational limits and service policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// How the Windows service is started.
    pub start_mode: StartMode,
    /// Whether the service may switch strategies without an operator command.
    pub auto_switch: bool,
    /// Legacy passive-failover switch.
    ///
    /// P4 moved the operator-facing switch to `[learning]`. An explicit false
    /// here is a kill switch that beats `[learning]` and is mirrored into
    /// snapshots; an explicit true is only a legacy opt-in when `[learning]`
    /// also leaves the feature on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive_failover: Option<bool>,
    /// Upper bound, in seconds, for a passive-failover handshake outcome.
    ///
    /// Only meaningful with `passive_failover`: an observed TLS handshake that
    /// stays silent longer than this records Timeout instead of waiting for
    /// `flow_ttl` (120 s by default), so a black-holed handshake can trip the
    /// breaker on a practical timescale. The value is ignored when the flag is
    /// off. A genuinely slow server above the timeout is counted as a failure,
    /// which is why the knob is opt-in and bounded to 1..=120 s. Default 10.
    #[serde(
        default = "default_passive_failover_timeout_secs",
        skip_serializing_if = "is_default_passive_failover_timeout"
    )]
    pub passive_failover_timeout_secs: u32,
    /// Update source and mode.
    pub updates: UpdatePolicy,
    /// Maximum strategy switches per domain per hour.
    pub max_switches_per_domain_per_hour: u32,
    /// Maximum candidate probes per domain per hour.
    ///
    /// Missing in older service.toml files: the safe default keeps existing
    /// configurations parseable instead of rejecting them on upgrade.
    #[serde(default = "default_max_probes_per_domain_per_hour")]
    pub max_probes_per_domain_per_hour: u32,
    /// Minimum time a strategy stays active before another switch.
    pub min_dwell_seconds: u64,
    /// Time budget for classifying one handshake packet.
    pub handshake_budget_micros: u64,
    /// Maximum client TCP segments with payload inspected per flow.
    ///
    /// Missing in older service.toml files: zero keeps the previous behaviour
    /// (every segment is classified and decided) and stays parseable on
    /// upgrade. Validation rejects values above 4096.
    #[serde(default)]
    pub max_data_packets: u32,
    /// Opt-in automatic pause when a third-party full-tunnel VPN owns the default route.
    ///
    /// Defaults to false and is omitted when false so older builds can still
    /// parse persisted snapshots during rollback.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vpn_auto_pause: bool,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            start_mode: StartMode::Demand,
            auto_switch: false,
            passive_failover: None,
            passive_failover_timeout_secs: default_passive_failover_timeout_secs(),
            updates: UpdatePolicy::default(),
            max_switches_per_domain_per_hour: 6,
            max_probes_per_domain_per_hour: default_max_probes_per_domain_per_hour(),
            min_dwell_seconds: 60,
            handshake_budget_micros: 5_000,
            max_data_packets: 0,
            vpn_auto_pause: false,
        }
    }
}

/// Passive self-tuning of allowlist rules (P4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningConfig {
    /// Whether a rule may fail over to its next candidate when the active
    /// strategy's handshake breaker opens, while `auto_switch` stays off.
    ///
    /// This is not score-based adaptation: no probes, samples or hysteresis
    /// are consulted. One failure episode allows at most one switch, and the
    /// switch is still bounded by the switch budget and the breaker cooldown.
    /// Defaults to true for allowlist rules; set false to return to Direct.
    // The section is input-only: persisted snapshots carry the effective
    // value in `[limits]`.passive_failover, which older builds already know, so
    // rollback keeps working with either value.
    #[serde(default = "default_learning_passive_failover", skip_serializing)]
    pub passive_failover: bool,
}

impl Default for LearningConfig {
    fn default() -> Self {
        Self {
            passive_failover: default_learning_passive_failover(),
        }
    }
}

/// Provenance of the effective passive-failover switch.
///
/// Captured from the raw `[learning]` and `[limits]` values before
/// `ServiceConfig::resolve_learning` normalises them, because the
/// normalised state (learning off, limits set to false) no longer says
/// which section turned the feature off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LearningProvenance {
    /// Raw `[learning]` passive_failover value before normalisation.
    pub learning_value: bool,
    /// Raw `[limits]` passive_failover value before normalisation, if present.
    pub limits_value: Option<bool>,
    /// Effective switch after the documented priority is applied.
    pub effective: bool,
    /// Section that decided the outcome: "limits", "learning" or "default".
    pub source_section: &'static str,
}

impl Default for LearningProvenance {
    fn default() -> Self {
        Self::from_raw(default_learning_passive_failover(), None)
    }
}

impl LearningProvenance {
    /// Computes provenance from the raw section values.
    ///
    /// An explicit `[limits]` false is a kill switch and always wins;
    /// otherwise `[learning]` decides, and the feature is on by default.
    /// An explicit `[learning]` true is indistinguishable from the absent
    /// section (the raw field is a plain bool), so it reports "default".
    #[must_use]
    pub fn from_raw(learning_value: bool, limits_value: Option<bool>) -> Self {
        let (effective, source_section) = if limits_value == Some(false) {
            (false, "limits")
        } else if !learning_value {
            (false, "learning")
        } else {
            (true, "default")
        };
        Self {
            learning_value,
            limits_value,
            effective,
            source_section,
        }
    }

    /// Returns the effective passive-failover switch.
    #[must_use]
    pub const fn effective_passive_failover(&self) -> bool {
        self.effective
    }
}

impl ServiceConfig {
    /// Returns the captured passive-failover provenance.
    ///
    /// Falls back to computing it from the current raw values when
    /// `resolve_learning` was never called (a manually assembled config).
    #[must_use]
    pub fn effective_learning_provenance(&self) -> LearningProvenance {
        self.learning_provenance.unwrap_or_else(|| {
            LearningProvenance::from_raw(
                self.learning.passive_failover,
                self.limits.passive_failover,
            )
        })
    }

    /// Resolves the input-only `[learning]` section against the legacy switch.
    ///
    /// An explicit legacy false is a kill switch that always wins; otherwise
    /// `[learning]` decides. Normalizing at load keeps a snapshot and its source
    /// documents equal, so re-applying the same configuration is a no-op.
    ///
    /// Provenance is captured before normalisation. Load, config apply
    /// and the store resolve in sequence against the already normalised
    /// values, so re-resolving that state keeps the capture instead of
    /// losing the deciding section; a value mutated after resolving is
    /// recaptured on the next call.
    pub fn resolve_learning(&mut self) {
        let already_captured = self.learning_provenance.is_some_and(|provenance| {
            // The captured raw values normalise to learning=false plus
            // limits=false when off, and stay unchanged when on. Only a
            // current state matching that outcome is a re-resolve of the
            // same capture; anything else was mutated after resolving.
            let normalized = if provenance.effective {
                (provenance.learning_value, provenance.limits_value)
            } else {
                (false, Some(false))
            };
            normalized == (self.learning.passive_failover, self.limits.passive_failover)
        });
        if !already_captured {
            self.learning_provenance = Some(LearningProvenance::from_raw(
                self.learning.passive_failover,
                self.limits.passive_failover,
            ));
        }
        if self.limits.passive_failover == Some(false) || !self.learning.passive_failover {
            self.learning.passive_failover = false;
            // The `[learning]` section is input-only, so a kill switch must be
            // encoded in the legacy key before a snapshot drops the section.
            self.limits.passive_failover = Some(false);
        }
    }
}

const fn default_learning_passive_failover() -> bool {
    true
}

/// Windows service start mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartMode {
    /// Started on demand by the CLI or SCM; no boot autostart.
    #[default]
    Demand,
    /// Started automatically at boot.
    Automatic,
}

/// How the service obtains updates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicy {
    /// Update mode.
    pub mode: UpdateMode,
    /// Update source.
    pub source: UpdateSource,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            mode: UpdateMode::Automatic,
            source: UpdateSource::GitHubReleases,
        }
    }
}

/// Update mode understood by the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Check, verify and stage updates automatically.
    Automatic,
    /// Only check and report; the operator applies updates.
    Manual,
    /// Do not update.
    Disabled,
}

/// Source of signed release artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    /// GitHub Releases with checksum and attestation verification.
    #[serde(rename = "github_releases")]
    GitHubReleases,
}

/// Circuit breaker thresholds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerConfig {
    /// Consecutive failures that open the breaker.
    pub failures: u32,
    /// Observation window for failure counting.
    pub window_seconds: u64,
    /// Time the breaker stays open before half-open probing.
    pub cooldown_seconds: u64,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failures: 3,
            window_seconds: 60,
            cooldown_seconds: 60,
        }
    }
}

/// One domain rule from domains.toml.
///
/// Exact patterns are stored as canonical DomainName strings, wildcard patterns
/// use a canonical suffix with a leading "*." and IPv4 rules use canonical
/// "network/prefix" form. Deserialization normalizes case and a trailing dot so
/// stored and compared rules always agree; a CIDR address with host bits set is
/// rejected instead of being silently masked.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DomainRule {
    /// Exact domain or wildcard suffix pattern.
    pub pattern: String,
    /// What the rule does with matching traffic.
    pub action: RuleAction,
    /// Strategies that may be selected for an allow rule.
    pub strategy_candidates: Vec<StrategyId>,
    /// Domain patterns that stay direct even when the rule matches.
    pub exclusions: Vec<String>,
    /// Optional zone/group name merging matching subdomains into one rule state key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// When true, strategy selection must not downgrade this rule to direct passthrough.
    /// Fail-open on malformed packets or runtime errors still applies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_direct: bool,
    /// Optional per-domain override for the global `[quic].mode` action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_action: Option<QuicAction>,
}

impl DomainRule {
    /// Returns true when the canonical domain matches this rule and is not excluded.
    ///
    /// A wildcard pattern matches subdomains only, not the suffix apex.
    #[must_use]
    pub fn matches(&self, domain: &DomainName) -> bool {
        if self
            .exclusions
            .iter()
            .any(|pattern| canonical_pattern_matches(pattern, domain))
        {
            return false;
        }
        canonical_pattern_matches(&self.pattern, domain)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainRuleWire {
    pattern: String,
    action: RuleAction,
    #[serde(default)]
    strategy_candidates: Vec<StrategyId>,
    #[serde(default)]
    exclusions: Vec<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    no_direct: bool,
    #[serde(default)]
    quic_action: Option<QuicAction>,
}

impl<'de> Deserialize<'de> for DomainRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = DomainRuleWire::deserialize(deserializer)?;
        let pattern = canonical_rule_pattern(&wire.pattern).map_err(|message| {
            serde::de::Error::custom(format!("invalid rule pattern: {message}"))
        })?;
        let mut exclusions = Vec::with_capacity(wire.exclusions.len());
        for exclusion in wire.exclusions {
            exclusions.push(canonical_domain_pattern(&exclusion).map_err(|message| {
                serde::de::Error::custom(format!("invalid domain pattern: {message}"))
            })?);
        }
        Ok(Self {
            pattern,
            action: wire.action,
            strategy_candidates: wire.strategy_candidates,
            exclusions,
            group: wire.group,
            no_direct: wire.no_direct,
            quic_action: wire.quic_action,
        })
    }
}

/// Action attached to a domain rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// The domain is in the allowlist and may be transformed.
    Allow,
    /// The domain always stays direct.
    Exclude,
}

/// Parameter table of a legacy strategy profile or of one typed step.
///
/// Exposed so the runtime builder can share the same reader code for flat
/// profiles and steps without depending on the `toml` crate directly.
pub type StrategyParameters = BTreeMap<String, toml::Value>;

/// One strategy profile from strategies.toml.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyConfig {
    /// Stable strategy identifier referenced by domain rules.
    pub id: StrategyId,
    /// Whether the strategy may be selected.
    pub enabled: bool,
    /// Relative risk assigned to the strategy.
    pub risk: RiskLevel,
    /// Relative cost used by scoring.
    pub cost: u32,
    /// Strategy-specific parameters passed to its transform.
    #[serde(default)]
    pub parameters: BTreeMap<String, toml::Value>,
    /// Typed steps of a composed profile.
    ///
    /// Absent for a legacy flat profile. A present list must not be empty and
    /// cannot be combined with `parameters`; validation owns the step shape and
    /// parameter rules so every typo is reported with the same diagnostics as a
    /// flat profile. A legacy profile serializes without the key at all, so a
    /// persisted snapshot stays byte-compatible with the earlier format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<StrategyStep>>,
    /// Optional TCP Window Size clamp (`wssize`) applied to real outbound TCP
    /// outputs of this strategy (1..=65535). Absent keeps the OS window intact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_size: Option<u16>,
}

/// One typed step of a composed strategy profile.
///
/// `kind` selects the step implementation (`fake` or `split`). Every other key
/// belongs to that step; unknown keys are kept here so validation can report
/// them instead of the parser rejecting the document before the field name is
/// known.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StrategyStep {
    /// Step kind: `fake` or `split`.
    pub kind: String,
    /// Parameters of this step only.
    #[serde(flatten)]
    pub parameters: BTreeMap<String, toml::Value>,
}

/// Risk classification of a strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Byte-level change with a small compatibility surface.
    Low,
    /// Change that may affect more middleboxes.
    Medium,
    /// Change with the largest compatibility surface.
    High,
}

/// Parsed domains.toml document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainsFile {
    /// Schema version of this document.
    pub version: u32,
    /// Rules in file order.
    #[serde(default)]
    pub rules: Vec<DomainRule>,
}

/// Parsed strategies.toml document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategiesFile {
    /// Schema version of this document.
    pub version: u32,
    /// Strategy profiles in file order.
    #[serde(default)]
    pub strategies: Vec<StrategyConfig>,
}

/// A complete candidate configuration: service, domains and strategies.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBundle {
    /// Service-wide configuration.
    pub service: ServiceConfig,
    /// Domain rules in evaluation order.
    pub domains: Vec<DomainRule>,
    /// Strategy catalog.
    pub strategies: Vec<StrategyConfig>,
}

impl ConfigBundle {
    /// Parses a bundle from the three TOML documents.
    ///
    /// Every document must declare the supported schema version. The service
    /// document is migrated first: a missing version defaults to the current
    /// schema with a warning, while any other version fails as
    /// `ConfigError::UnsupportedVersion` before validation runs.
    pub fn from_toml_strs(
        service_toml: &str,
        domains_toml: &str,
        strategies_toml: &str,
    ) -> ConfigResult<Self> {
        Self::from_toml_strs_with_warnings(service_toml, domains_toml, strategies_toml)
            .map(|(bundle, _)| bundle)
    }

    /// Parses a bundle and returns the warnings produced by migration.
    ///
    /// The service document is migrated first, so a legacy file without a
    /// version field loads with a `schema.version_defaulted` warning instead
    /// of failing as a parse error.
    pub fn from_toml_strs_with_warnings(
        service_toml: &str,
        domains_toml: &str,
        strategies_toml: &str,
    ) -> ConfigResult<(Self, Vec<ConfigWarning>)> {
        Self::from_toml_sources(service_toml, domains_toml, strategies_toml, None)
    }

    /// Parses source documents and overlays optional local domain rules.
    pub fn from_toml_sources(
        service_toml: &str,
        domains_toml: &str,
        strategies_toml: &str,
        user_domains_toml: Option<&str>,
    ) -> ConfigResult<(Self, Vec<ConfigWarning>)> {
        let documents = [
            (SERVICE_FILE, Some(service_toml)),
            (DOMAINS_FILE, Some(domains_toml)),
            (STRATEGIES_FILE, Some(strategies_toml)),
            (DOMAINS_USER_FILE, user_domains_toml),
        ];
        for (file, raw) in documents {
            if raw.is_some_and(|text| text.len() as u64 > MAX_CONFIG_FILE_BYTES) {
                return Err(ConfigError::parse_message(
                    file,
                    format!("configuration file exceeds {MAX_CONFIG_FILE_BYTES} byte limit"),
                ));
            }
        }

        let (mut service, warnings) = migrate_service_toml(service_toml)?;
        check_file_version(SERVICE_FILE, service.version)?;
        service.resolve_learning();

        // Check the declared version before the typed parse: a v2 document
        // may carry fields the v1 structs do not know, and an unknown-field
        // error would hide the real problem (unsupported schema version).
        check_document_version(DOMAINS_FILE, domains_toml)?;
        check_document_version(STRATEGIES_FILE, strategies_toml)?;

        let mut domains: DomainsFile = toml::from_str(domains_toml)
            .map_err(|error| ConfigError::parse(DOMAINS_FILE, error, domains_toml))?;
        let strategies: StrategiesFile = toml::from_str(strategies_toml)
            .map_err(|error| ConfigError::parse(STRATEGIES_FILE, error, strategies_toml))?;

        if let Some(raw) = user_domains_toml {
            let user = parse_user_domains(raw)?;
            let overridden: std::collections::BTreeSet<_> = user
                .rules
                .iter()
                .map(|rule| rule.pattern.as_str())
                .collect();
            domains
                .rules
                .retain(|rule| !overridden.contains(rule.pattern.as_str()));
            domains.rules.extend(user.rules);
        }

        Ok((
            Self {
                service,
                domains: domains.rules,
                strategies: strategies.strategies,
            },
            warnings,
        ))
    }

    /// Loads the required and optional documents from a configuration directory.
    pub fn load(directory: &Path) -> ConfigResult<Self> {
        Self::load_with_warnings(directory).map(|(bundle, _)| bundle)
    }

    /// Loads configuration documents and returns migration warnings.
    pub fn load_with_warnings(directory: &Path) -> ConfigResult<(Self, Vec<ConfigWarning>)> {
        let service = read_document(directory, SERVICE_FILE)?;
        let domains = read_document(directory, DOMAINS_FILE)?;
        let strategies = read_document(directory, STRATEGIES_FILE)?;
        let user = read_user_domains(directory)?;
        Self::from_toml_sources(&service, &domains, &strategies, user.as_deref())
    }

    /// Normalizes every domain pattern to its canonical form.
    ///
    /// TOML deserialization already canonicalizes rules; this method covers
    /// bundles assembled directly in Rust before they are applied or compared.
    pub fn canonicalize(&mut self) -> ConfigResult<()> {
        for rule in &mut self.domains {
            rule.pattern = canonical_rule_pattern(&rule.pattern).map_err(canonical_error)?;
            for exclusion in &mut rule.exclusions {
                *exclusion = canonical_domain_pattern(exclusion).map_err(canonical_error)?;
            }
        }
        Ok(())
    }
}

/// Parses and checks a standalone `domains.toml` document.
pub fn parse_domains_file(raw: &str) -> ConfigResult<DomainsFile> {
    check_document_version(DOMAINS_FILE, raw)?;
    let document: DomainsFile =
        toml::from_str(raw).map_err(|error| ConfigError::parse(DOMAINS_FILE, error, raw))?;
    crate::validate::validate_unique_patterns(&document.rules).map_err(ConfigError::Validation)?;
    Ok(document)
}

/// Loads and validates a `domains.toml` file from a local path.
pub fn load_domains_file(path: &Path) -> ConfigResult<DomainsFile> {
    use std::io::Read;
    validate_local_config_path(path)?;
    let file = std::fs::File::open(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "configuration entry is not a regular file",
            ),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_FILE_BYTES} bytes"),
            ),
        });
    }
    let mut limited = file.take(MAX_CONFIG_FILE_BYTES + 1);
    let mut raw = String::new();
    limited
        .read_to_string(&mut raw)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if raw.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_FILE_BYTES} bytes"),
            ),
        });
    }
    parse_domains_file(&raw)
}

/// Reads the optional user source with the same checks as required documents.
pub fn read_user_domains(directory: &Path) -> ConfigResult<Option<String>> {
    match read_document(directory, DOMAINS_USER_FILE) {
        Ok(text) => Ok(Some(text)),
        Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Parses and checks the standalone user document before any domain rule is merged.
pub fn parse_user_domains(raw: &str) -> ConfigResult<DomainsFile> {
    check_document_version(DOMAINS_USER_FILE, raw)?;
    let document: DomainsFile =
        toml::from_str(raw).map_err(|error| ConfigError::parse(DOMAINS_USER_FILE, error, raw))?;
    crate::validate::validate_unique_patterns(&document.rules).map_err(ConfigError::Validation)?;
    Ok(document)
}

fn canonical_error(message: String) -> ConfigError {
    ConfigError::parse_message(DOMAINS_FILE, message)
}

/// Maximum size of a single TOML configuration file (2 MiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Rejects UNC paths and any symlink/reparse-point along `path` and its
/// existing ancestors.
pub fn validate_local_config_path(path: &Path) -> ConfigResult<()> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        for component in path.components() {
            if let Component::Prefix(prefix) = component {
                match prefix.kind() {
                    Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_) => {
                        return Err(ConfigError::Io {
                            path: path.to_path_buf(),
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "UNC and device paths are not permitted for configuration files",
                            ),
                        });
                    }
                    _ => {}
                }
            }
        }
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\") && !raw.starts_with(r"\\?\") {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UNC paths are not permitted for configuration files",
                ),
            });
        }
    }

    let mut acc = std::path::PathBuf::new();
    for component in path.components() {
        acc.push(component);
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match std::fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigError::Io {
                        path: acc,
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "configuration path must not traverse symlinks",
                        ),
                    });
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Err(ConfigError::Io {
                            path: acc,
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "configuration path must not traverse reparse points",
                            ),
                        });
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(ConfigError::Io { path: acc, source }),
        }
    }
    Ok(())
}

fn read_document(directory: &Path, name: &'static str) -> ConfigResult<String> {
    use std::io::Read;
    validate_local_config_path(directory)?;
    let path = directory.join(name);
    validate_local_config_path(&path)?;

    let file = std::fs::File::open(&path).map_err(|source| ConfigError::Io {
        path: path.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ConfigError::Io {
        path: path.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ConfigError::Io {
            path,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "configuration entry is not a regular file",
            ),
        });
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::Io {
            path,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_FILE_BYTES} byte limit"),
            ),
        });
    }
    let mut limited = file.take(MAX_CONFIG_FILE_BYTES + 1);
    let mut buf = String::new();
    limited
        .read_to_string(&mut buf)
        .map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?;
    if buf.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::Io {
            path,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_FILE_BYTES} byte limit"),
            ),
        });
    }
    Ok(buf)
}

/// Rejects an unsupported document version before the typed parse.
///
/// A newer document may use fields this build's structs do not know; parsing
/// it first would report an unknown field instead of the actual version
/// mismatch. A missing or non-u32 version is left to the typed parser, which
/// keeps the TOML span in its diagnostic.
fn check_document_version(file: &'static str, raw: &str) -> ConfigResult<()> {
    let document: toml::Table =
        toml::from_str(raw).map_err(|error| ConfigError::parse(file, error, raw))?;
    match document.get("version") {
        Some(toml::Value::Integer(version)) => match u32::try_from(*version) {
            Ok(version) => check_file_version(file, version),
            // A negative or oversized integer is a type error: the typed
            // parser reports it with its span.
            Err(_) => Ok(()),
        },
        // Missing or non-integer: the typed parser owns the diagnostic.
        _ => Ok(()),
    }
}

/// Returns true for a canonical exact domain or wildcard suffix that is
/// suitable for DPI domain policy. IP literals and single-label/TLD wildcards
/// are rejected even though DomainName can parse some of them syntactically.
#[must_use]
pub(crate) fn valid_domain_pattern(pattern: &str) -> bool {
    let Ok(canonical) = canonical_domain_pattern(pattern) else {
        return false;
    };
    domain_pattern_is_safe(&canonical)
}

/// Returns true for any canonical rule pattern: exact domain, leading wildcard
/// suffix or IPv4 CIDR.
///
/// CIDR rules are accepted for both allow and exclude actions; the kind is
/// decided by the pattern itself, not by the action. A bare IPv4 address
/// without a prefix is rejected so an operator cannot accidentally widen a
/// single address to a domain rule.
#[must_use]
pub(crate) fn valid_rule_pattern(pattern: &str) -> bool {
    let Ok(canonical) = canonical_rule_pattern(pattern) else {
        return false;
    };
    if canonical.contains('/') {
        return true;
    }
    domain_pattern_is_safe(&canonical)
}

/// Returns true for a valid domain rule `group` identifier.
///
/// Matches `adpi_model::DomainName::parse` constraints so any accepted group
/// name converts cleanly to a canonical zone [`DomainName`]: non-empty ASCII
/// labels (1..=63 bytes) separated by `.`, using only alphanumeric characters
/// and `-` (no whitespace, underscores, leading/trailing dots or hyphens, or
/// empty labels), up to 128 bytes total.
#[must_use]
pub(crate) fn valid_group_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn domain_pattern_is_safe(canonical: &str) -> bool {
    let host = canonical.strip_prefix("*.").unwrap_or(canonical);
    host.parse::<IpAddr>().is_err() && host.contains('.')
}

/// Normalizes an exact domain or leading wildcard suffix to canonical form.
///
/// Case and one trailing dot are normalized through DomainName. Surrounding
/// whitespace, embedded wildcards, paths and non-ASCII input are rejected
/// because they cannot be normalized to a safe matching key.
pub fn canonical_domain_pattern(pattern: &str) -> Result<String, String> {
    if pattern.is_empty() {
        return Err("domain pattern is empty".to_owned());
    }
    if pattern.trim() != pattern {
        return Err("domain pattern has leading or trailing whitespace".to_owned());
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.contains('*') {
            return Err("wildcard is only supported as a single leading '*.'".to_owned());
        }
        let suffix = DomainName::parse(suffix)
            .map_err(|error| format!("invalid wildcard suffix: {error}"))?;
        return Ok(format!("*.{}", suffix.as_str()));
    }

    if pattern.contains('*') {
        return Err("wildcard is only supported as a leading '*.'".to_owned());
    }

    let host = DomainName::parse(pattern).map_err(|error| error.to_string())?;
    Ok(host.as_str().to_owned())
}

/// Normalizes a rule pattern: exact domain, leading wildcard suffix or IPv4
/// CIDR.
///
/// The configuration keeps one string field per rule, so this function decides
/// the pattern kind from its shape. An IPv4 address must carry a prefix; a
/// bare address fails instead of being read as four numeric DNS labels.
pub fn canonical_rule_pattern(pattern: &str) -> Result<String, String> {
    if pattern.contains('/') {
        let cidr = Ipv4Cidr::parse(pattern).map_err(|error| error.to_string())?;
        return Ok(cidr.to_string());
    }
    if pattern.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(
            "IPv4 rule patterns must use CIDR notation; append /32 for a single address".to_owned(),
        );
    }
    canonical_domain_pattern(pattern)
}

fn canonical_pattern_matches(pattern: &str, domain: &DomainName) -> bool {
    match canonical_domain_pattern(pattern) {
        Ok(canonical) => match canonical.strip_prefix("*.") {
            Some(suffix) => domain.as_str().ends_with(&format!(".{suffix}")),
            None => domain.as_str() == canonical,
        },
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE: &str = "version = 1\n";

    #[test]
    fn in_memory_sources_enforce_each_document_byte_limit() {
        let mut at_limit = format!("{SERVICE}#");
        at_limit.push_str(&"x".repeat(MAX_CONFIG_FILE_BYTES as usize - at_limit.len()));
        ConfigBundle::from_toml_sources(SERVICE, &at_limit, SERVICE, Some(&at_limit)).unwrap();

        let oversized = format!("{at_limit}x");
        for (index, file) in [
            SERVICE_FILE,
            DOMAINS_FILE,
            STRATEGIES_FILE,
            DOMAINS_USER_FILE,
        ]
        .into_iter()
        .enumerate()
        {
            let mut sources = [SERVICE; 4];
            sources[index] = &oversized;
            let error = ConfigBundle::from_toml_sources(
                sources[0],
                sources[1],
                sources[2],
                Some(sources[3]),
            )
            .unwrap_err();
            assert!(
                matches!(error, ConfigError::Parse { file: name, .. } if name == file),
                "{error}"
            );
        }
    }

    #[test]
    fn load_checks_and_merges_optional_user_rules() {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("adpi-user-domains-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in [SERVICE_FILE, DOMAINS_FILE, STRATEGIES_FILE] {
            std::fs::write(dir.join(name), SERVICE).unwrap();
        }
        let base = format!("{SERVICE}[[rules]]\npattern = \"example.com\"\naction = \"allow\"\n");
        std::fs::write(dir.join(DOMAINS_FILE), base).unwrap();
        assert_eq!(
            ConfigBundle::load(&dir).unwrap().domains[0].action,
            RuleAction::Allow
        );
        let user = dir.join("domains.user.toml");
        let rule = "[[rules]]\npattern = \"EXAMPLE.COM.\"\naction = \"exclude\"\n";
        std::fs::write(&user, format!("{SERVICE}{rule}")).unwrap();
        let bundle = ConfigBundle::load(&dir).unwrap();
        assert_eq!(bundle.domains.len(), 1);
        assert_eq!(bundle.domains[0].action, RuleAction::Exclude);
        std::fs::write(&user, format!("{SERVICE}{rule}{rule}")).unwrap();
        let ConfigError::Validation(error) = ConfigBundle::load(&dir).unwrap_err() else {
            panic!("expected duplicate validation issue");
        };
        assert_eq!(
            error.issues()[0].code(),
            crate::ValidationCode::DuplicatePattern
        );
        std::fs::write(&user, "version = 2").unwrap();
        assert!(matches!(
            ConfigBundle::load(&dir),
            Err(ConfigError::UnsupportedVersion {
                file: "domains.user.toml",
                found: 2
            })
        ));
        std::fs::write(&user, vec![b'#'; MAX_CONFIG_FILE_BYTES as usize + 1]).unwrap();
        let error = ConfigBundle::load(&dir).unwrap_err();
        assert!(error.to_string().contains("limit"), "{error}");
        std::fs::remove_file(&user).unwrap();
        std::fs::create_dir(&user).unwrap();
        assert!(matches!(
            ConfigBundle::load(&dir),
            Err(ConfigError::Io { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_v2_document_with_a_v2_only_field_reports_the_version() {
        let domains = r#"version = 2
mode = "strict"
"#;
        match ConfigBundle::from_toml_strs(SERVICE, domains, "version = 1\n").unwrap_err() {
            ConfigError::UnsupportedVersion { file, found } => {
                assert_eq!(file, DOMAINS_FILE);
                assert_eq!(found, 2);
            }
            other => panic!("expected an unsupported domains version, got {other}"),
        }

        let strategies = r#"version = 2
catalog = "strict"
"#;
        match ConfigBundle::from_toml_strs(SERVICE, "version = 1\n", strategies).unwrap_err() {
            ConfigError::UnsupportedVersion { file, found } => {
                assert_eq!(file, STRATEGIES_FILE);
                assert_eq!(found, 2);
            }
            other => panic!("expected an unsupported strategies version, got {other}"),
        }
    }

    #[test]
    fn a_non_integer_version_keeps_the_toml_span() {
        let domains = r#"version = "two"
"#;
        match ConfigBundle::from_toml_strs(SERVICE, domains, "version = 1\n").unwrap_err() {
            ConfigError::Parse { file, line, .. } => {
                assert_eq!(file, DOMAINS_FILE);
                assert_eq!(line, Some(1));
            }
            other => panic!("expected a domains parse error, got {other}"),
        }
    }

    #[test]
    fn read_document_rejects_unc_and_oversized_files() {
        let unc = Path::new(r"\\127.0.0.1\share\config");
        let err = super::read_document(unc, DOMAINS_FILE).expect_err("UNC must be rejected");
        assert!(matches!(err, ConfigError::Io { .. }), "{err}");

        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("adpi-schema-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let oversized = vec![b'#'; (super::MAX_CONFIG_FILE_BYTES as usize) + 1];
        std::fs::write(dir.join(SERVICE_FILE), oversized).expect("write oversized");
        let err =
            super::read_document(&dir, SERVICE_FILE).expect_err("oversized TOML must be rejected");
        assert!(err.to_string().contains("limit"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
