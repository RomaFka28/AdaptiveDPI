//! Separate macOS profile schema (\`macos.toml\`).
//!
//! Windows service settings (WinDivert filters, QUIC/voice capture, DNS pin,
//! learning, updater) are intentionally absent. Only settings that the macOS
//! backend can honour live here, so an imported Windows service.toml does not
//! silently enable packet-level behaviour on macOS.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::error::MacError;

/// Schema version of \`macos.toml\`.
pub const MACOS_PROFILE_SCHEMA_VERSION: u32 = 1;

/// Default loopback listener for the unprivileged CONNECT proxy.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:10808";

/// Backend families understood by this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    /// Unprivileged local HTTP CONNECT / SOCKS5 proxy on a loopback address.
    ///
    /// Applications must opt in by configuring the proxy; system traffic is
    /// not intercepted.
    LocalConnectProxy,
    /// Transparent Network Extension provider (`NETransparentProxyProvider`).
    ///
    /// Requires Apple Developer Team signing, Network Extension entitlement,
    /// and explicit user approval via SystemExtensions. Packet-level
    /// WinDivert transformations are never available even in this mode.
    TransparentProxy,
}

impl BackendMode {
    /// Stable lowercase name used in status and doctor output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalConnectProxy => "local_connect_proxy",
            Self::TransparentProxy => "transparent_proxy",
        }
    }

    /// Capabilities actually supported by this backend mode on macOS.
    #[must_use]
    pub const fn capabilities(self) -> BackendCapabilities {
        match self {
            Self::LocalConnectProxy => BackendCapabilities {
                mode: self,
                supports_direct: true,
                supports_flow_passthrough: true,
                supports_transparent_interception: false,
                supports_packet_split: false,
                supports_fake_packets: false,
                supports_udp_transform: false,
            },
            Self::TransparentProxy => BackendCapabilities {
                mode: self,
                supports_direct: true,
                supports_flow_passthrough: true,
                supports_transparent_interception: true,
                supports_packet_split: false,
                supports_fake_packets: false,
                supports_udp_transform: false,
            },
        }
    }
}

/// Explicit platform capability matrix exposed to Swift, CLI, and policy checks.
///
/// Low-level WinDivert features (`packet_split`, `fake_packets`,
/// `udp_transform`) are always `false` on macOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// Backend mode these capabilities describe.
    pub mode: BackendMode,
    /// Explicit direct/passthrough routing is supported.
    pub supports_direct: bool,
    /// Bidirectional byte-stream relay without TLS MITM is supported.
    pub supports_flow_passthrough: bool,
    /// System-wide flow interception via `NETransparentProxyProvider`.
    pub supports_transparent_interception: bool,
    /// Arbitrary TCP segment splitting / ordering / MSS / wssize control.
    pub supports_packet_split: bool,
    /// Forged IP/TCP fake packets (badsum, autottl, md5, seqovl).
    pub supports_fake_packets: bool,
    /// Raw UDP/QUIC/voice packet manipulation.
    pub supports_udp_transform: bool,
}

/// Honest support status for a single strategy identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategySupport {
    /// Strategy identifier from config (e.g. `direct`, `tls_split`).
    pub id: String,
    /// True only when the selected macOS backend can genuinely execute it.
    pub supported: bool,
    /// Machine-readable explanation.
    pub reason: &'static str,
}

/// Known WinDivert-only strategies that can never run on macOS flow APIs.
const WINDIVERT_ONLY_STRATEGIES: &[(&str, &str)] = &[
    (
        "tcp_split",
        "requires_packet_level_tcp_segmentation_unavailable_on_flow_api",
    ),
    (
        "split_position",
        "requires_packet_level_tcp_segmentation_unavailable_on_flow_api",
    ),
    (
        "tls_split",
        "requires_packet_level_tcp_segmentation_unavailable_on_flow_api",
    ),
    (
        "http_host_split",
        "requires_packet_level_tcp_segmentation_unavailable_on_flow_api",
    ),
    (
        "tls_record_split",
        "requires_tls_framing_modification_not_enabled_in_passthrough",
    ),
    (
        "tls_multidisorder",
        "requires_out_of_order_tcp_segments_unavailable_on_flow_api",
    ),
    ("seqovl", "requires_tcp_seq_control_unavailable_on_flow_api"),
    ("mss", "requires_syn_mss_control_unavailable_on_flow_api"),
    (
        "wssize",
        "requires_tcp_window_control_unavailable_on_flow_api",
    ),
    (
        "tls_split_wssize",
        "requires_tcp_window_control_unavailable_on_flow_api",
    ),
    (
        "fake_tls",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
    (
        "tls_fake_sni",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
    (
        "tls_fake_autottl",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
    (
        "tls_fake_badsum",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
    (
        "tls_fake_md5",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
    (
        "quic_fake",
        "requires_raw_udp_packet_injection_unavailable_on_flow_api",
    ),
    (
        "voice_fake",
        "requires_raw_udp_packet_injection_unavailable_on_flow_api",
    ),
    (
        "fake",
        "requires_raw_packet_injection_unavailable_on_flow_api",
    ),
];

/// Explicit macOS flow strategies that work without root, WinDivert, or TLS MITM.
/// WinDivert IDs (`tcp_split`, `tls_split`, `fake_tls`, etc.) are intentionally
/// NOT aliased here so capabilities remain completely honest.
const MACOS_FLOW_STRATEGIES: &[(&str, &str)] = &[
    (
        "macos_tlsrec_midsld",
        "supported_tls_record_split_midsld_no_mitm",
    ),
    (
        "macos_tlsrec_sniext",
        "supported_tls_record_split_sniext_no_mitm",
    ),
    (
        "macos_clienthello_split",
        "supported_best_effort_nodelay_split",
    ),
    ("macos_oob_split", "supported_bsd_msg_oob_split"),
];

/// Evaluate whether `strategy_id` is genuinely supported by `mode`.
///
/// Composite and unknown strategy IDs are always reported unsupported so no
/// required transformation step is ever dropped silently. On macOS, combining
/// `oob` with `disorder` is also rejected.
#[must_use]
pub fn evaluate_strategy_support(mode: BackendMode, strategy_id: &str) -> StrategySupport {
    let caps = mode.capabilities();
    let trimmed = strategy_id.trim();
    if trimmed == "direct" && caps.supports_direct {
        return StrategySupport {
            id: trimmed.to_owned(),
            supported: true,
            reason: "supported_direct_passthrough",
        };
    }
    if caps.supports_flow_passthrough {
        if let Some((_, reason)) = MACOS_FLOW_STRATEGIES.iter().find(|(id, _)| *id == trimmed) {
            return StrategySupport {
                id: trimmed.to_owned(),
                supported: true,
                reason,
            };
        }
    }
    if trimmed.contains("oob") && trimmed.contains("disorder") {
        return StrategySupport {
            id: trimmed.to_owned(),
            supported: false,
            reason: "incompatible_oob_and_disorder_on_macos",
        };
    }
    if let Some((_, reason)) = WINDIVERT_ONLY_STRATEGIES
        .iter()
        .find(|(id, _)| *id == trimmed)
    {
        return StrategySupport {
            id: trimmed.to_owned(),
            supported: false,
            reason,
        };
    }
    if trimmed.contains('+') || trimmed.contains(',') || trimmed.starts_with("composite") {
        return StrategySupport {
            id: trimmed.to_owned(),
            supported: false,
            reason: "composite_strategy_unsupported_on_macos",
        };
    }
    StrategySupport {
        id: trimmed.to_owned(),
        supported: false,
        reason: "unknown_or_unsupported_strategy",
    }
}

/// Complete capability report emitted by `capabilities` CLI and C ABI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesReport {
    /// Backend capability flags.
    pub backend: BackendCapabilities,
    /// Signing status for privileged Network Extension activation.
    pub network_extension_signing: &'static str,
    /// Support status for known strategies.
    pub strategies: Vec<StrategySupport>,
}

/// Build the honest capability report for `mode`.
#[must_use]
pub fn capabilities_report(mode: BackendMode) -> CapabilitiesReport {
    let mut strategies = Vec::with_capacity(1 + WINDIVERT_ONLY_STRATEGIES.len());
    strategies.push(evaluate_strategy_support(mode, "direct"));
    for (id, _) in WINDIVERT_ONLY_STRATEGIES {
        strategies.push(evaluate_strategy_support(mode, id));
    }
    CapabilitiesReport {
        backend: mode.capabilities(),
        network_extension_signing: "blocked_requires_apple_developer_team",
        strategies,
    }
}

/// Backend section of the macOS profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    /// Backend implementation selected for this profile.
    pub mode: BackendMode,
    /// Loopback socket address in \`host:port\` form.
    pub listen: String,
}

/// Resource and timeout limits for the local flow proxy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Timeout for connecting to the upstream target, in milliseconds.
    pub connect_timeout_ms: u64,
    /// Timeout for reading the CONNECT request and first client chunk.
    pub handshake_timeout_ms: u64,
    /// Idle read/write timeout for an established flow.
    pub io_timeout_ms: u64,
    /// Maximum number of concurrent flows; excess connections are refused.
    pub max_pending_flows: usize,
    /// Maximum size of the CONNECT request head, in bytes.
    pub max_header_bytes: usize,
    /// Maximum size of the first client chunk that may be split.
    pub max_first_chunk_bytes: usize,
    /// Pause between split writes of the first client chunk, in milliseconds.
    pub split_delay_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 3_000,
            handshake_timeout_ms: 2_000,
            io_timeout_ms: 30_000,
            max_pending_flows: 64,
            max_header_bytes: 8 * 1024,
            max_first_chunk_bytes: 16 * 1024,
            split_delay_ms: 5,
        }
    }
}

/// Validated macOS profile loaded from \`macos.toml\`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacProfile {
    /// Schema version of this document.
    pub version: u32,
    /// Backend selection and listener address.
    pub backend: BackendConfig,
    /// Resource and timeout limits.
    #[serde(default)]
    pub limits: LimitsConfig,
}

impl MacProfile {
    /// Builds the safe default loopback profile used by migration.
    #[must_use]
    pub fn default_local() -> Self {
        Self {
            version: MACOS_PROFILE_SCHEMA_VERSION,
            backend: BackendConfig {
                mode: BackendMode::LocalConnectProxy,
                listen: DEFAULT_LISTEN.to_owned(),
            },
            limits: LimitsConfig::default(),
        }
    }

    /// Parses \`macos.toml\` text and validates it.
    ///
    /// # Errors
    ///
    /// Returns a parse, version or validation error without touching the
    /// network or filesystem.
    pub fn from_toml(raw: &str) -> Result<Self, MacError> {
        if raw.len() as u64 > adpi_config::schema::MAX_CONFIG_FILE_BYTES {
            return Err(MacError::Validation("profile too large".into()));
        }
        let profile: Self = toml::from_str(raw).map_err(|error| MacError::Parse {
            file: crate::config::MACOS_PROFILE_FILE,
            message: error.message().to_owned(),
        })?;
        if profile.version != MACOS_PROFILE_SCHEMA_VERSION {
            return Err(MacError::UnsupportedVersion {
                file: crate::config::MACOS_PROFILE_FILE,
                found: i64::from(profile.version),
            });
        }
        profile.validate()?;
        Ok(profile)
    }

    /// Serializes the profile as TOML for migration output.
    ///
    /// # Errors
    ///
    /// Returns a parse error if the value cannot be represented as TOML.
    pub fn to_toml(&self) -> Result<String, MacError> {
        let value = toml::Value::try_from(self).map_err(|error| MacError::Parse {
            file: crate::config::MACOS_PROFILE_FILE,
            message: error.to_string(),
        })?;
        toml::to_string_pretty(&value).map_err(|error| MacError::Parse {
            file: crate::config::MACOS_PROFILE_FILE,
            message: error.to_string(),
        })
    }

    /// Parses and validates the loopback listener address.
    ///
    /// # Errors
    ///
    /// Returns a validation error when the address is malformed or not
    /// loopback; binding a non-loopback proxy would expose it to the network.
    pub fn listen_addr(&self) -> Result<SocketAddr, MacError> {
        let address: SocketAddr = self.backend.listen.parse().map_err(|_| {
            MacError::Validation(format!(
                "backend.listen {:?} is not a socket address",
                self.backend.listen
            ))
        })?;
        if !address.ip().is_loopback() {
            return Err(MacError::Validation(format!(
                "backend.listen {} is not loopback; the unprivileged proxy refuses non-loopback addresses",
                address
            )));
        }
        Ok(address)
    }

    /// Checks profile values without opening sockets or reading files.
    ///
    /// # Errors
    ///
    /// Returns a validation error naming the first out-of-range field.
    pub fn validate(&self) -> Result<(), MacError> {
        if self.version != MACOS_PROFILE_SCHEMA_VERSION {
            return Err(MacError::UnsupportedVersion {
                file: crate::config::MACOS_PROFILE_FILE,
                found: i64::from(self.version),
            });
        }
        self.listen_addr()?;
        let l = &self.limits;
        check_range(
            "limits.connect_timeout_ms",
            l.connect_timeout_ms,
            100,
            30_000,
        )?;
        check_range(
            "limits.handshake_timeout_ms",
            l.handshake_timeout_ms,
            100,
            10_000,
        )?;
        check_range("limits.io_timeout_ms", l.io_timeout_ms, 500, 300_000)?;
        check_range(
            "limits.max_pending_flows",
            l.max_pending_flows as u64,
            1,
            1_024,
        )?;
        check_range(
            "limits.max_header_bytes",
            l.max_header_bytes as u64,
            256,
            16_384,
        )?;
        check_range(
            "limits.max_first_chunk_bytes",
            l.max_first_chunk_bytes as u64,
            512,
            65_536,
        )?;
        check_range("limits.split_delay_ms", l.split_delay_ms, 0, 100)?;
        Ok(())
    }
}

fn check_range(field: &str, value: u64, min: u64, max: u64) -> Result<(), MacError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(MacError::Validation(format!(
            "{field} = {value} is outside {min}..={max}"
        )))
    }
}
