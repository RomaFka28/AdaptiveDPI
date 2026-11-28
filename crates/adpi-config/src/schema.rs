//! Versioned TOML documents for service, domain and strategy configuration.
//!
//! The three documents share one schema version. Parsing is strict: every
//! struct denies unknown fields so a typo cannot silently fall back to a
//! default. Missing sections take the safe defaults implemented by
//! ServiceConfig::default.

use std::collections::BTreeMap;
use std::path::Path;

use adpi_model::{DomainName, StrategyId};
use serde::{Deserialize, Serialize};

use crate::{check_file_version, ConfigError, ConfigResult};

/// Schema version understood by this build.
pub const SCHEMA_VERSION: u32 = 1;

/// Logical name of the service document.
pub const SERVICE_FILE: &str = "service.toml";

/// Logical name of the domain rules document.
pub const DOMAINS_FILE: &str = "domains.toml";

/// Logical name of the strategy catalog document.
pub const STRATEGIES_FILE: &str = "strategies.toml";

/// TCP ports captured in the MVP.
pub const MVP_TCP_PORTS: [u16; 2] = [80, 443];

/// Service-wide configuration loaded from service.toml.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Schema version of this document.
    pub version: u32,
    /// Packet capture filter.
    #[serde(default)]
    pub filter: FilterConfig,
    /// Capture queue sizing.
    #[serde(default)]
    pub queue: QueueConfig,
    /// Operational limits and service policy.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Circuit breaker thresholds.
    #[serde(default)]
    pub breaker: BreakerConfig,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            version: SCHEMA_VERSION,
            filter: FilterConfig::default(),
            queue: QueueConfig::default(),
            limits: LimitsConfig::default(),
            breaker: BreakerConfig::default(),
        }
    }
}

/// Packet capture filter.
///
/// The MVP captures IPv4 TCP only; the remaining switches exist so validation
/// can reject an attempt to widen the filter.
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
            ports: MVP_TCP_PORTS.to_vec(),
        }
    }
}

/// Bounded capture queue configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueConfig {
    /// Maximum number of packets waiting for processing.
    pub capacity: u32,
    /// Maximum number of packets processed per batch.
    pub batch_size: u32,
    /// Maximum time a packet may wait before the flow falls back to direct.
    pub max_wait_micros: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            capacity: 4096,
            batch_size: 64,
            max_wait_micros: 2_000,
        }
    }
}

/// Operational limits and service policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// How the Windows service is started.
    pub start_mode: StartMode,
    /// Whether the service may switch strategies without an operator command.
    pub auto_switch: bool,
    /// Update source and mode.
    pub updates: UpdatePolicy,
    /// Maximum strategy switches per domain per hour.
    pub max_switches_per_domain_per_hour: u32,
    /// Minimum time a strategy stays active before another switch.
    pub min_dwell_seconds: u64,
    /// Time budget for classifying one handshake packet.
    pub handshake_budget_micros: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            start_mode: StartMode::Demand,
            auto_switch: false,
            updates: UpdatePolicy::default(),
            max_switches_per_domain_per_hour: 6,
            min_dwell_seconds: 60,
            handshake_budget_micros: 5_000,
        }
    }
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
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainRule {
    /// Exact domain or wildcard suffix pattern.
    pub pattern: String,
    /// What the rule does with matching traffic.
    pub action: RuleAction,
    /// Strategies that may be selected for an allow rule.
    #[serde(default)]
    pub strategy_candidates: Vec<StrategyId>,
    /// Domain patterns that stay direct even when the rule matches.
    #[serde(default)]
    pub exclusions: Vec<String>,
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
    /// Domain and strategy documents must already declare the supported schema
    /// version. The service document version is checked by validation together
    /// with its thresholds and transport settings.
    pub fn from_toml_strs(
        service_toml: &str,
        domains_toml: &str,
        strategies_toml: &str,
    ) -> ConfigResult<Self> {
        let service: ServiceConfig = toml::from_str(service_toml)
            .map_err(|error| ConfigError::parse(SERVICE_FILE, error))?;
        let domains: DomainsFile = toml::from_str(domains_toml)
            .map_err(|error| ConfigError::parse(DOMAINS_FILE, error))?;
        let strategies: StrategiesFile = toml::from_str(strategies_toml)
            .map_err(|error| ConfigError::parse(STRATEGIES_FILE, error))?;

        check_file_version(DOMAINS_FILE, domains.version)?;
        check_file_version(STRATEGIES_FILE, strategies.version)?;

        Ok(Self {
            service,
            domains: domains.rules,
            strategies: strategies.strategies,
        })
    }

    /// Loads the three documents from a configuration directory.
    pub fn load(directory: &Path) -> ConfigResult<Self> {
        let service = read_document(directory, SERVICE_FILE)?;
        let domains = read_document(directory, DOMAINS_FILE)?;
        let strategies = read_document(directory, STRATEGIES_FILE)?;
        Self::from_toml_strs(&service, &domains, &strategies)
    }
}

fn read_document(directory: &Path, name: &'static str) -> ConfigResult<String> {
    let path = directory.join(name);
    std::fs::read_to_string(&path).map_err(|source| ConfigError::Io { path, source })
}

/// Returns true when the pattern is an exact domain or a wildcard suffix.
#[must_use]
pub(crate) fn valid_domain_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.trim() != pattern {
        return false;
    }
    let host = pattern.strip_prefix("*.").unwrap_or(pattern);
    DomainName::parse(host).is_ok()
}
