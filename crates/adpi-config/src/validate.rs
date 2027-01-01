//! Semantic validation for a candidate configuration bundle.
//!
//! Validation runs before any file is replaced. It rejects unsupported schema
//! versions, unsafe MVP settings, out-of-range thresholds, an empty allowlist
//! and domain rules that reference unknown or disabled strategies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use adpi_model::DomainName;

use crate::schema::{
    valid_domain_pattern, valid_group_name, valid_rule_pattern, ConfigBundle, DomainRule,
    StrategyConfig, StrategyParameters, StrategyStep, UpdateMode, UpdateSource, ALLOWED_TCP_PORTS,
    DNS_PIN_MAX_HOSTS, DNS_PIN_MAX_REFRESH_SECONDS, DNS_PIN_MIN_REFRESH_SECONDS,
    QUIC_FAKE_MAX_REPEATS, QUIC_FAKE_MAX_TTL, QUIC_FRAGMENT_MAX_BYTES, QUIC_FRAGMENT_MIN_BYTES,
    QUIC_FRAGMENT_UNIT_BYTES, SCHEMA_VERSION, VOICE_FAKE_MAX_REPEATS, VOICE_FAKE_MAX_TTL,
};
use crate::{ConfigWarning, RuleAction, StartMode};

/// Machine-readable category of a validation issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationCode {
    /// The document declares a schema version this build does not understand.
    UnsupportedVersion,
    /// A numeric threshold is outside its accepted range.
    ThresholdOutOfRange,
    /// The filter or queue settings would widen capture beyond the MVP.
    InvalidFilter,
    /// IPv4 TCP capture is required, or IPv6 was requested.
    UnsafeTransport,
    /// The opt-in QUIC section is incomplete or names an invalid value.
    InvalidQuicConfig,
    /// The voice section is incomplete or names an invalid value.
    InvalidVoiceConfig,
    /// The opt-in hosts pin section is incomplete or names an invalid host.
    InvalidDnsPin,
    /// The service was configured to start automatically.
    UnsafeStartMode,
    /// Automatic strategy switching was requested in configuration.
    UnsafeAutoSwitch,
    /// The update policy does not use automatic GitHub Releases.
    UnsafeUpdatePolicy,
    /// No allow rule is present.
    EmptyAllowlist,
    /// A rule references a strategy that is absent or disabled.
    UnknownStrategy,
    /// Two strategies share one identifier.
    DuplicateStrategy,
    /// A strategy identifier has an unsupported shape.
    InvalidStrategyId,
    /// A domain rule has no strategy candidate.
    MissingStrategyCandidates,
    /// A domain pattern is not a valid exact domain or wildcard suffix.
    InvalidPattern,
    /// Two domain rules share one pattern.
    DuplicatePattern,
    /// A strategy identifier has no registered parameter schema.
    UnknownStrategyId,
    /// A required parameter is absent from a strategy profile.
    MissingStrategyParameter,
    /// A strategy profile declares a parameter its schema does not define.
    UnknownStrategyParameter,
    /// A parameter has the wrong type, an invalid value or a value out of range.
    InvalidStrategyParameter,
    /// The typed `steps` list has an invalid shape (empty, unknown or duplicate
    /// kind, or mixed with legacy flat parameters).
    InvalidStrategySteps,
}

/// One rejected property of a candidate configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationIssue {
    code: ValidationCode,
    field: String,
    message: String,
}

impl ValidationIssue {
    /// Returns the issue category.
    #[must_use]
    pub fn code(&self) -> ValidationCode {
        self.code
    }

    /// Returns the dotted field path of the offending value.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Returns the operator-facing explanation.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Collection of every issue found in one candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    issues: Vec<ValidationIssue>,
}

impl ValidationError {
    /// Returns all findings in discovery order.
    #[must_use]
    pub fn issues(&self) -> &[ValidationIssue] {
        &self.issues
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} problem(s)", self.issues.len())?;
        for issue in &self.issues {
            write!(f, "; {}: {}", issue.field, issue.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationError {}

/// Validates a candidate bundle.
///
/// Returns warnings for accepted settings that may be inert at runtime, such
/// as a split offset larger than one typical MTU payload. Schema migration
/// warnings are produced elsewhere and merged by the store.
pub fn validate_bundle(bundle: &ConfigBundle) -> Result<Vec<ConfigWarning>, ValidationError> {
    let mut issues = Vec::new();
    let mut warnings = Vec::new();

    validate_service(bundle, &mut issues, &mut warnings);
    validate_strategies(&bundle.strategies, &mut issues, &mut warnings);
    validate_domains(&bundle.domains, &bundle.strategies, &mut issues);

    if issues.is_empty() {
        Ok(warnings)
    } else {
        Err(ValidationError { issues })
    }
}

fn validate_service(
    bundle: &ConfigBundle,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let service = &bundle.service;

    if service.version != SCHEMA_VERSION {
        push(
            issues,
            ValidationCode::UnsupportedVersion,
            "service.version",
            format!(
                "expected schema version {SCHEMA_VERSION}, found {}",
                service.version
            ),
        );
    }

    let filter = &service.filter;
    if !filter.ipv4 || !filter.tcp {
        push(
            issues,
            ValidationCode::UnsafeTransport,
            "service.filter",
            "the MVP requires IPv4 TCP capture",
        );
    }
    if filter.ipv6 {
        push(
            issues,
            ValidationCode::UnsafeTransport,
            "service.filter",
            "IPv6 is excluded from the MVP",
        );
    }
    // The narrow inbound predicate is part of the TCP clause, so enabling it
    // while TCP capture is off would silently do nothing. The MVP switches are
    // already rejected above; this issue names the inert field itself.
    if filter.narrow_inbound && (!filter.ipv4 || !filter.tcp) {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter.narrow_inbound",
            "narrow inbound capture requires IPv4 TCP capture",
        );
    }
    validate_quic(service, issues);
    validate_voice(service, issues);
    validate_dns_pin(service, issues);
    if filter.ports.is_empty() {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter.ports",
            "at least one TCP port is required",
        );
    }
    let mut seen_ports = BTreeSet::new();
    for port in &filter.ports {
        if !ALLOWED_TCP_PORTS.contains(port) {
            push(
                issues,
                ValidationCode::InvalidFilter,
                "service.filter.ports",
                format!("port {port} is not in allowed TCP ports {ALLOWED_TCP_PORTS:?}"),
            );
        }
        if !seen_ports.insert(*port) {
            push(
                issues,
                ValidationCode::InvalidFilter,
                "service.filter.ports",
                format!("port {port} is listed more than once"),
            );
        }
    }

    let queue = &service.queue;
    if !(64..=65_536).contains(&queue.capacity) {
        push_threshold(issues, "service.queue.capacity", queue.capacity, 64, 65_536);
    }
    if queue.batch_size == 0 || queue.batch_size > queue.capacity {
        push(
            issues,
            ValidationCode::ThresholdOutOfRange,
            "service.queue.batch_size",
            format!(
                "batch size {} must be between 1 and queue capacity {}",
                queue.batch_size, queue.capacity
            ),
        );
    } else if queue.batch_size > queue.effective_batch_size() {
        warnings.push(ConfigWarning::new(
            "queue.batch_size_clamped",
            format!(
                "service.queue.batch_size requests {} packets, WinDivert will receive at most {} per batch",
                queue.batch_size,
                queue.effective_batch_size()
            ),
        ));
    }
    if !(1..=20_000).contains(&queue.max_wait_micros) {
        push_threshold(
            issues,
            "service.queue.max_wait_micros",
            queue.max_wait_micros,
            1,
            20_000,
        );
    }

    let limits = &service.limits;
    if limits.start_mode != StartMode::Demand {
        push(
            issues,
            ValidationCode::UnsafeStartMode,
            "service.limits.start_mode",
            "the service must use demand start; boot autostart is disabled",
        );
    }
    if limits.auto_switch {
        push(
            issues,
            ValidationCode::UnsafeAutoSwitch,
            "service.limits.auto_switch",
            "automatic strategy switching is enabled only by an explicit admin 'auto-switch enable' command, never by configuration",
        );
    }
    if !(1..=120).contains(&limits.passive_failover_timeout_secs) {
        push_threshold(
            issues,
            "service.limits.passive_failover_timeout_secs",
            limits.passive_failover_timeout_secs,
            1,
            120,
        );
    }
    if limits.updates.mode != UpdateMode::Automatic
        || limits.updates.source != UpdateSource::GitHubReleases
    {
        push(
            issues,
            ValidationCode::UnsafeUpdatePolicy,
            "service.limits.updates",
            "updates must be automatic and sourced from GitHub Releases",
        );
    }
    if !(1..=6).contains(&limits.max_switches_per_domain_per_hour) {
        push_threshold(
            issues,
            "service.limits.max_switches_per_domain_per_hour",
            limits.max_switches_per_domain_per_hour,
            1,
            6,
        );
    }
    if !(1..=60).contains(&limits.max_probes_per_domain_per_hour) {
        push_threshold(
            issues,
            "service.limits.max_probes_per_domain_per_hour",
            limits.max_probes_per_domain_per_hour,
            1,
            60,
        );
    }
    if !(60..=3_600).contains(&limits.min_dwell_seconds) {
        push_threshold(
            issues,
            "service.limits.min_dwell_seconds",
            limits.min_dwell_seconds,
            60,
            3_600,
        );
    }
    if !(100..=50_000).contains(&limits.handshake_budget_micros) {
        push_threshold(
            issues,
            "service.limits.handshake_budget_micros",
            limits.handshake_budget_micros,
            100,
            50_000,
        );
    }
    if limits.max_data_packets > 4_096 {
        push_threshold(
            issues,
            "service.limits.max_data_packets",
            limits.max_data_packets,
            0,
            4_096,
        );
    }

    let breaker = &service.breaker;
    if !(1..=20).contains(&breaker.failures) {
        push_threshold(issues, "service.breaker.failures", breaker.failures, 1, 20);
    }
    if !(1..=600).contains(&breaker.window_seconds) {
        push_threshold(
            issues,
            "service.breaker.window_seconds",
            breaker.window_seconds,
            1,
            600,
        );
    }
    if !(60..=3_600).contains(&breaker.cooldown_seconds) {
        push_threshold(
            issues,
            "service.breaker.cooldown_seconds",
            breaker.cooldown_seconds,
            60,
            3_600,
        );
    }
}

/// Validates the UDP/QUIC capture switches together.
///
/// QUIC capture is accepted only when both filter switches agree, the quic
/// section is enabled, and the fake profile is complete. Every inconsistency is
/// rejected instead of silently leaving one side enabled, so a typo cannot
/// turn capture on without the operator asking for it.
fn validate_quic(service: &crate::schema::ServiceConfig, issues: &mut Vec<ValidationIssue>) {
    let filter = &service.filter;
    let quic = &service.quic;

    // UDP may be enabled by the QUIC branch or the voice branch; the pair is
    // only inconsistent when neither section asks for UDP.
    if filter.udp && !filter.quic && !service.voice.enabled {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter",
            "filter.udp requires either filter.quic or an enabled voice section",
        );
    }
    if filter.quic && !filter.udp {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter",
            "filter.quic requires filter.udp = true",
        );
    }
    if filter.udp && filter.quic && !quic.enabled {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.quic.enabled",
            "UDP/QUIC capture requires service.quic.enabled = true",
        );
    }
    if quic.enabled && (!filter.udp || !filter.quic) {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter",
            "service.quic.enabled requires filter.udp = true and filter.quic = true",
        );
    }
    if quic.fragment_bytes != 0
        && (!(QUIC_FRAGMENT_MIN_BYTES..=QUIC_FRAGMENT_MAX_BYTES).contains(&quic.fragment_bytes)
            || !quic.fragment_bytes.is_multiple_of(QUIC_FRAGMENT_UNIT_BYTES))
    {
        push(
            issues,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fragment_bytes",
            format!(
                "fragment_bytes {} must be 0 (off) or a multiple of {} between {} and {}",
                quic.fragment_bytes,
                QUIC_FRAGMENT_UNIT_BYTES,
                QUIC_FRAGMENT_MIN_BYTES,
                QUIC_FRAGMENT_MAX_BYTES
            ),
        );
    }
    if !quic.enabled {
        // A fake section without enablement is inert and accepted: an operator
        // can prepare the parameters before turning capture on.
        return;
    }
    if matches!(
        quic.mode,
        crate::schema::QuicMode::Drop | crate::schema::QuicMode::IcmpUnreachable
    ) {
        return;
    }

    let Some(fake) = quic.fake.as_ref() else {
        push(
            issues,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fake",
            "service.quic.enabled requires a [quic.fake] section",
        );
        return;
    };
    if let Err(error) = DomainName::parse(&fake.fake_host) {
        push(
            issues,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fake.fake_host",
            format!("fake_host is not a valid domain: {error}"),
        );
    }
    if !(1..=QUIC_FAKE_MAX_TTL).contains(&fake.ttl) {
        push(
            issues,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fake.ttl",
            format!("ttl {} must be between 1 and {QUIC_FAKE_MAX_TTL}", fake.ttl),
        );
    }
    if !(1..=QUIC_FAKE_MAX_REPEATS).contains(&fake.repeats) {
        push(
            issues,
            ValidationCode::InvalidQuicConfig,
            "service.quic.fake.repeats",
            format!(
                "repeats {} must be between 1 and {QUIC_FAKE_MAX_REPEATS}",
                fake.repeats
            ),
        );
    }
}

/// The hosts pin section mutates the system hosts file, so an enabled section
/// must list a small set of plain lower-case DNS names without duplicates.
fn validate_dns_pin(service: &crate::schema::ServiceConfig, issues: &mut Vec<ValidationIssue>) {
    let pin = &service.dns_pin;
    // The interval bound is checked even for a disabled section: an
    // out-of-range value is a configuration error, not an inactive one, and
    // the startup snapshot carries it into the pin thread on the next start.
    if pin.refresh_seconds != 0 && pin.refresh_seconds < DNS_PIN_MIN_REFRESH_SECONDS {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.refresh_seconds",
            format!(
                "refresh interval must be 0 or between {DNS_PIN_MIN_REFRESH_SECONDS} and {DNS_PIN_MAX_REFRESH_SECONDS} seconds, found {}",
                pin.refresh_seconds
            ),
        );
    }
    if pin.refresh_seconds > DNS_PIN_MAX_REFRESH_SECONDS {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.refresh_seconds",
            format!(
                "refresh interval must be at most {DNS_PIN_MAX_REFRESH_SECONDS} seconds, found {}",
                pin.refresh_seconds
            ),
        );
    }
    if pin.auto && !pin.verify {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.verify",
            "auto discovery requires certificate verification",
        );
    }
    if !pin.enabled {
        return;
    }
    if pin.hosts.is_empty() && pin.static_hosts.is_empty() && !pin.auto {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.hosts",
            "service.dns_pin.enabled requires at least one host name",
        );
        return;
    }
    if pin.hosts.len() > DNS_PIN_MAX_HOSTS {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.hosts",
            format!(
                "at most {DNS_PIN_MAX_HOSTS} host names are accepted, found {}",
                pin.hosts.len()
            ),
        );
    }
    for (name, ip) in &pin.static_hosts {
        if !valid_pin_host(name) {
            push(
                issues,
                ValidationCode::InvalidDnsPin,
                "service.dns_pin.static_hosts",
                format!("{name:?} is not a plain lower-case DNS name"),
            );
        }
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_link_local()
        {
            push(
                issues,
                ValidationCode::InvalidDnsPin,
                "service.dns_pin.static_hosts",
                format!("{name:?} maps to disallowed IPv4 address {ip}"),
            );
        }
    }
    for host in &pin.hosts {
        if pin
            .static_hosts
            .keys()
            .any(|name| name.eq_ignore_ascii_case(host))
        {
            push(
                issues,
                ValidationCode::InvalidDnsPin,
                "service.dns_pin.static_hosts",
                format!("{host:?} is listed in both hosts and static_hosts"),
            );
        }
    }
    let mut names: BTreeSet<&str> = pin.hosts.iter().map(String::as_str).collect();
    names.extend(pin.static_hosts.keys().map(String::as_str));
    if names.len() > DNS_PIN_MAX_HOSTS {
        push(
            issues,
            ValidationCode::InvalidDnsPin,
            "service.dns_pin.static_hosts",
            format!(
                "at most {DNS_PIN_MAX_HOSTS} host names are accepted across hosts and static_hosts (auto expands into the same limit), found {}",
                names.len()
            ),
        );
    }
    let mut seen = BTreeSet::new();
    for (index, host) in pin.hosts.iter().enumerate() {
        if !valid_pin_host(host) {
            push(
                issues,
                ValidationCode::InvalidDnsPin,
                format!("service.dns_pin.hosts[{index}]"),
                format!("{host:?} is not a plain lower-case DNS name"),
            );
        } else if !seen.insert(host.as_str()) {
            push(
                issues,
                ValidationCode::InvalidDnsPin,
                format!("service.dns_pin.hosts[{index}]"),
                format!("{host:?} is listed twice"),
            );
        }
    }
}

/// Accepted shape of one pinned host: lower-case labels of ASCII letters,
/// digits, hyphen or underscore, containing at least one dot and not an IP literal.
fn valid_pin_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || byte == b'_'
                })
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Voice capture follows the same fail-closed rules as QUIC: every switch and
/// the fake profile must agree, and an inert section is accepted so parameters
/// can be prepared before capture is turned on.
fn validate_voice(service: &crate::schema::ServiceConfig, issues: &mut Vec<ValidationIssue>) {
    let filter = &service.filter;
    let voice = &service.voice;

    if voice.enabled && !filter.udp {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter.udp",
            "service.voice.enabled requires filter.udp = true",
        );
    }
    if voice.enabled && (!filter.ipv4 || filter.ipv6) {
        push(
            issues,
            ValidationCode::InvalidFilter,
            "service.filter",
            "service.voice.enabled requires IPv4-only capture (ipv4 = true, ipv6 = false)",
        );
    }
    if let Some(increment) = voice.udplen_increment {
        if !(2..=64).contains(&increment) {
            push(
                issues,
                ValidationCode::InvalidVoiceConfig,
                "service.voice.udplen_increment",
                format!("udplen_increment {increment} must be between 2 and 64"),
            );
        }
    }
    if !voice.enabled {
        return;
    }

    let Some(fake) = voice.fake.as_ref() else {
        push(
            issues,
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake",
            "service.voice.enabled requires a [voice.fake] section",
        );
        return;
    };
    if fake.ttl > VOICE_FAKE_MAX_TTL {
        push(
            issues,
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake.ttl",
            format!(
                "ttl {} must be 0 (keep the captured TTL) or at most {VOICE_FAKE_MAX_TTL}",
                fake.ttl
            ),
        );
    }
    if !(1..=VOICE_FAKE_MAX_REPEATS).contains(&fake.repeats) {
        push(
            issues,
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake.repeats",
            format!(
                "repeats {} must be between 1 and {VOICE_FAKE_MAX_REPEATS}",
                fake.repeats
            ),
        );
    }
    if fake.delay_ms > crate::schema::VOICE_FAKE_MAX_DELAY_MS {
        push(
            issues,
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake.delay_ms",
            format!(
                "delay_ms {} must be at most {}",
                fake.delay_ms,
                crate::schema::VOICE_FAKE_MAX_DELAY_MS
            ),
        );
    }
    if fake.mode == crate::schema::VoiceFakeMode::QuicInitial && fake.delay_ms > 0 {
        push(
            issues,
            ValidationCode::InvalidVoiceConfig,
            "service.voice.fake.delay_ms",
            "delay_ms > 0 is only supported when mode = \"pre_junk\"",
        );
    }
}

fn validate_strategies(
    strategies: &[StrategyConfig],
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let mut seen = BTreeSet::new();
    for (index, strategy) in strategies.iter().enumerate() {
        let field = format!("strategies[{index}].id");
        if !valid_strategy_id(strategy.id.as_str()) {
            push(
                issues,
                ValidationCode::InvalidStrategyId,
                field.clone(),
                format!(
                    "strategy id {:?} must use lowercase ASCII letters, digits, '-' or '_'",
                    strategy.id.as_str()
                ),
            );
        }
        if strategy.window_size == Some(0) {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("strategies[{index}].window_size"),
                format!(
                    "strategy {} window_size must be at least 1 (zero would advertise a closed TCP window)",
                    strategy.id
                ),
            );
        }
        if !seen.insert(strategy.id.as_str()) {
            push(
                issues,
                ValidationCode::DuplicateStrategy,
                field.clone(),
                format!("strategy id {} is declared more than once", strategy.id),
            );
        }
        if !(1..=100).contains(&strategy.cost) {
            push_threshold(
                issues,
                format!("strategies[{index}].cost"),
                strategy.cost,
                1,
                100,
            );
        }
        if valid_strategy_id(strategy.id.as_str()) {
            if strategy.steps.is_some() {
                validate_strategy_steps(index, strategy, issues, warnings);
            } else {
                match parameter_specs(strategy.id.as_str()) {
                    Some(specs) => validate_parameters(index, strategy, specs, issues, warnings),
                    None => {
                        let mut message = format!(
                            "strategy id {} has no registered parameter schema",
                            strategy.id
                        );
                        if let Some(hint) = retired_strategy_hint(strategy.id.as_str()) {
                            message.push_str(": ");
                            message.push_str(hint);
                        }
                        push(issues, ValidationCode::UnknownStrategyId, field, message);
                    }
                }
            }
        }
    }
}

/// Validates a composed profile expressed as typed steps.
///
/// A present list must contain one or two steps: at most one `fake` and at most
/// one `split`, in any order. It cannot be combined with the legacy flat
/// parameter table, because the two spellings would otherwise disagree about
/// which parameters are active. Every step parameter is checked against that
/// step's own schema, so fake parameters on the split step (and vice versa) are
/// rejected instead of silently ignored.
fn validate_strategy_steps(
    index: usize,
    strategy: &StrategyConfig,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let steps = strategy.steps.as_deref().unwrap_or_default();
    if !strategy.parameters.is_empty() {
        push(
            issues,
            ValidationCode::InvalidStrategySteps,
            format!("strategies[{index}].parameters"),
            format!(
                "strategy {} mixes typed steps with legacy [strategies.parameters]; keep only one form",
                strategy.id
            ),
        );
    }
    if steps.is_empty() {
        push(
            issues,
            ValidationCode::InvalidStrategySteps,
            format!("strategies[{index}].steps"),
            format!(
                "strategy {} declares an empty steps list; add a fake step, a split step or both",
                strategy.id
            ),
        );
        return;
    }

    let mut seen = BTreeSet::new();
    let mut fake_parameters: Option<&BTreeMap<String, toml::Value>> = None;
    let mut has_split = false;
    let mut has_hostfakesplit = false;
    let mut has_syndata = false;
    let mut has_udplen = false;
    let mut ipfrag_parameters: Option<&BTreeMap<String, toml::Value>> = None;
    for (step_index, step) in steps.iter().enumerate() {
        let kind_field = format!("strategies[{index}].steps[{step_index}].kind");
        let Some(specs) = step_parameter_specs(step.kind.as_str()) else {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                kind_field,
                format!(
                    "unknown step kind {:?}; expected a fake, split, hostfakesplit, syndata, udplen or ipfrag step",
                    step.kind
                ),
            );
            continue;
        };
        if !seen.insert(step.kind.as_str()) {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                kind_field,
                format!(
                    "step kind {} is declared more than once; at most one of each kind is allowed",
                    step.kind
                ),
            );
            continue;
        }
        match step.kind.as_str() {
            "fake" => fake_parameters = Some(&step.parameters),
            "split" => has_split = true,
            "hostfakesplit" => has_hostfakesplit = true,
            "syndata" => has_syndata = true,
            "udplen" => has_udplen = true,
            "ipfrag" => ipfrag_parameters = Some(&step.parameters),
            _ => {}
        }
        if (has_split || fake_parameters.is_some()) && has_hostfakesplit {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                kind_field,
                "hostfakesplit cannot be combined with fake or split steps; keep only hostfakesplit",
            );
            continue;
        }
        if (has_split || fake_parameters.is_some() || has_hostfakesplit) && has_syndata {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                kind_field,
                "syndata cannot be combined with other steps; keep only syndata",
            );
            continue;
        }
        let standalone_count = usize::from(has_udplen) + usize::from(ipfrag_parameters.is_some());
        if (has_udplen || ipfrag_parameters.is_some())
            && (has_split
                || fake_parameters.is_some()
                || has_hostfakesplit
                || has_syndata
                || standalone_count > 1)
        {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                kind_field,
                "udplen and ipfrag cannot be combined with other step kinds",
            );
            continue;
        }
        validate_step_parameters(index, step_index, strategy, step, specs, issues, warnings);
    }
    if let Some(params) = ipfrag_parameters {
        let pos_tcp = params.get("pos_tcp").and_then(toml::Value::as_integer);
        let pos_udp = params.get("pos_udp").and_then(toml::Value::as_integer);
        if pos_tcp.is_none() && pos_udp.is_none() {
            push(
                issues,
                ValidationCode::InvalidStrategySteps,
                format!("strategies[{index}].steps"),
                "ipfrag step requires pos_tcp, pos_udp, or both",
            );
        }
        if let Some(pos) = pos_tcp {
            if pos % 8 != 0 {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    format!("strategies[{index}].steps"),
                    format!("ipfrag pos_tcp {pos} must be a multiple of 8"),
                );
            }
        }
        if let Some(pos) = pos_udp {
            if pos % 8 != 0 {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    format!("strategies[{index}].steps"),
                    format!("ipfrag pos_udp {pos} must be a multiple of 8"),
                );
            }
        }
    }
    if has_syndata && strategy.risk != crate::schema::RiskLevel::High {
        push(
            issues,
            ValidationCode::InvalidStrategyParameter,
            format!("strategies[{index}].risk"),
            "syndata strategies must declare risk = \"high\"",
        );
    }

    // The decoy alone only helps the first packets; without a split step the
    // real ClientHello stays whole and a reassembling DPI keeps its SNI.
    if !has_split && !has_hostfakesplit {
        if let Some(parameters) = fake_parameters {
            let repeats = parameters
                .get("repeats")
                .and_then(toml::Value::as_integer)
                .unwrap_or(1);
            let seq_offset = parameters
                .get("seq_offset")
                .and_then(toml::Value::as_integer)
                .unwrap_or(0);
            if repeats > 1 || seq_offset > 0 {
                warnings.push(ConfigWarning::new(
                    "strategy.fake_tls_without_split",
                    format!(
                        "strategy {} enables repeats/seq_offset without a split step; the real ClientHello stays whole, so a reassembling DPI still reads its SNI",
                        strategy.id
                    ),
                ));
            }
        }
    }
}

fn validate_step_parameters(
    index: usize,
    step_index: usize,
    strategy: &StrategyConfig,
    step: &StrategyStep,
    specs: &[ParameterSpec],
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let prefix = format!("strategies[{index}].steps[{step_index}]");
    for (name, value) in &step.parameters {
        if contains_non_finite(value) {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{prefix}.{name}"),
                format!("parameter {name} must be a finite value"),
            );
        }
        if !specs.iter().any(|spec| spec.name == name) {
            let expected: Vec<&str> = specs.iter().map(|spec| spec.name).collect();
            push(
                issues,
                ValidationCode::UnknownStrategyParameter,
                format!("{prefix}.{name}"),
                format!(
                    "parameter {name} is not supported by the {} step of strategy {}; expected {}",
                    step.kind,
                    strategy.id,
                    expected.join(", ")
                ),
            );
        }
    }

    validate_step_cross_fields(index, step_index, strategy, step, issues);

    // Only split offsets need the MTU advisory; a fake step has no split.
    let offset_kind = if step.kind == "split" {
        "tls_split"
    } else {
        "tls_fake_sni"
    };
    for spec in specs {
        match step.parameters.get(spec.name) {
            None if spec.required => push(
                issues,
                ValidationCode::MissingStrategyParameter,
                format!("{prefix}.{}", spec.name),
                format!(
                    "required parameter {} is missing for the {} step of strategy {}",
                    spec.name, step.kind, strategy.id
                ),
            ),
            None => {}
            Some(value) => validate_parameter_value(
                format!("{prefix}.{}", spec.name),
                strategy.id.as_str(),
                SplitAdvisory {
                    kind: offset_kind,
                    emits_fakes: strategy
                        .steps
                        .as_deref()
                        .is_some_and(|steps| steps.iter().any(|step| step.kind == "fake")),
                },
                spec,
                value,
                issues,
                warnings,
            ),
        }
    }
}

/// Applies rules that span more than one parameter of the same step.
fn validate_step_cross_fields(
    index: usize,
    step_index: usize,
    strategy: &StrategyConfig,
    step: &StrategyStep,
    issues: &mut Vec<ValidationIssue>,
) {
    let prefix = format!("strategies[{index}].steps[{step_index}]");
    let has = |name: &str| step.parameters.contains_key(name);
    match step.kind.as_str() {
        "fake" => {
            if strategy.enabled {
                match (has("fake_host"), has("sni")) {
                    (false, false) => push(
                        issues,
                        ValidationCode::MissingStrategyParameter,
                        format!("{prefix}.fake_host"),
                        format!(
                            "the fake step of strategy {} requires exactly one of fake_host or sni",
                            strategy.id
                        ),
                    ),
                    (true, true) => push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        format!("{prefix}.sni"),
                        "fake_host and sni are mutually exclusive; keep only one fake SNI source",
                    ),
                    _ => {}
                }
            }
            let seq_offset = step
                .parameters
                .get("seq_offset")
                .and_then(toml::Value::as_integer)
                .unwrap_or(0);
            if has("tcp_seq_offset") && seq_offset > 0 {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    format!("{prefix}.tcp_seq_offset"),
                    "tcp_seq_offset and seq_offset > 0 are mutually exclusive",
                );
            }
        }
        "syndata" => match (has("fake_host"), has("payload_len")) {
            (false, false) => push(
                issues,
                ValidationCode::MissingStrategyParameter,
                format!("{prefix}.fake_host"),
                format!(
                    "the syndata step of strategy {} requires exactly one of fake_host or payload_len",
                    strategy.id
                ),
            ),
            (true, true) => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{prefix}.payload_len"),
                "fake_host and payload_len are mutually exclusive in syndata",
            ),
            _ => {}
        },
        "split" => {
            let both = has("split_offset") && has("split_positions");
            if both {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    format!("{prefix}.split_positions"),
                    "split_offset and split_positions are mutually exclusive; keep only one split form",
                );
            } else if !has("split_offset") && !has("split_positions") {
                push(
                    issues,
                    ValidationCode::MissingStrategyParameter,
                    format!("{prefix}.split_offset"),
                    format!(
                        "the split step of strategy {} requires either split_offset or split_positions",
                        strategy.id
                    ),
                );
            }
            validate_randomize_split(
                &step.parameters,
                format!("{prefix}.randomize_split"),
                issues,
            );
        }
        _ => {}
    }

    if step.kind == "fake" || step.kind == "hostfakesplit" {
        validate_auto_ttl_parameters(&step.parameters, &prefix, issues);
    }

    if has("sni") && has("rndsni") {
        push(
            issues,
            ValidationCode::InvalidStrategyParameter,
            format!("{prefix}.rndsni"),
            "sni and rndsni are mutually exclusive; rndsni already supplies every fake name",
        );
    }
    if step.kind == "split" {
        let seqovl = step
            .parameters
            .get("seqovl")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        if seqovl > 0 && !has("split_offset") && !has("split_positions") {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{prefix}.seqovl"),
                "seqovl requires a real split (split_offset or split_positions); without one the ClientHello stays whole",
            );
        }
        validate_seqovl_pattern(
            &step.parameters,
            seqovl,
            format!("{prefix}.seqovl_pattern"),
            issues,
        );
    }
}

/// Ranges mirrored from the Task 6 profile constructors.
///
/// The configuration crate does not depend on adpi-strategies; these constants
/// track TlsRecordSplitProfile::MAX_SPLIT_AT, TcpSplitProfile::MAX_SPLIT_AT and
/// FakeTlsProfile::MAX_TTL.
const TLS_RECORD_SPLIT_MAX: u64 = 16_384;
const TCP_SPLIT_MAX: u64 = 65_495;
const FAKE_TLS_MAX_TTL: u64 = 16;
const FAKE_TLS_MAX_REPEATS: u64 = 8;
const FAKE_TLS_MAX_SEQ_OFFSET: u64 = 65_535;
const FAKE_TLS_MAX_ACK_OFFSET: i64 = 65_535;
const FAKE_TLS_MAX_AUTO_TTL_DELTA: u64 = 16;
const FAKE_TLS_MAX_AUTO_TTL_MIN: u64 = 16;
const FAKE_TLS_MAX_AUTO_TTL_MAX: u64 = 32;
const FAKE_TLS_DEFAULT_AUTO_TTL_MIN: i64 = 2;
const FAKE_TLS_DEFAULT_AUTO_TTL_MAX: i64 = 16;
/// Mirrors TlsRecordSplitProfile::MAX_SPLIT_POSITIONS.
const MAX_SPLIT_POSITIONS: usize = 8;
/// Mirrors TlsRecordSplitProfile::MAX_SEQOVL.
const MAX_SEQOVL: u64 = 1_024;
/// Mirrors SplitBase::NAMES.
const SPLIT_POSITION_NAMES: [&str; 6] = ["sni", "sniext", "host", "sld", "midsld", "endhost"];
/// Mirrors SeqOvlPattern::NAMES.
const SEQOVL_PATTERN_NAMES: [&str; 5] = ["real", "google", "iana", "stun", "zero"];
/// Mirrors FakeClientHelloTemplate::NAMES.
const FAKE_TEMPLATE_NAMES: [&str; 2] = ["minimal", "tls13_browser"];

/// Maximum absolute offset a split position suffix may carry.
///
/// Mirrors TlsSplitPosition::MAX_DELTA: an offset is a small correction around
/// a name anchor, not an arbitrary numeric split.
const MAX_SPLIT_POSITION_DELTA: u16 = 64;

/// Accepts `base` or `base+N` / `base-N` with a bounded decimal offset.
fn is_known_split_position(name: &str) -> bool {
    let (base, suffix) = match name.find(['+', '-']) {
        Some(index) => (&name[..index], Some(&name[index..])),
        None => (name, None),
    };
    if !SPLIT_POSITION_NAMES.contains(&base) {
        return false;
    }
    let Some(suffix) = suffix else {
        return true;
    };
    let digits = &suffix[1..];
    !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && digits
            .parse::<u16>()
            .is_ok_and(|delta| delta <= MAX_SPLIT_POSITION_DELTA)
}
/// Upper bound on the rndsni rotation list. Eight names cover a repeat burst
/// (FakeTlsProfile::MAX_REPEATS) without turning one profile into an
/// unbounded allocation from user input.
const MAX_RNDSNI_NAMES: usize = 8;
/// Split offsets above the payload of one ordinary 1500-byte IPv4 frame are
/// accepted, because a large ClientHello or HTTP head can exceed it. On normal
/// paths the split becomes inert; whether that also means a direct packet
/// depends on the profile shape, because a fake step still emits copies.
///
/// `1_448 = 1500 MTU - 20 IPv4 header - 32 TCP header with timestamp options`
/// is the largest TCP payload a single segment normally has.
const TYPICAL_SPLIT_OFFSET_MAX: u64 = 1_448;
/// `tls_split` counts from the TLS record payload, which starts after the
/// five-byte record header, and the split must leave at least one byte:
/// `1_448 - 5 - 1 = 1_442` is the largest useful offset on the same path.
const TLS_SPLIT_OFFSET_USEFUL_MAX: u64 = 1_442;

/// Returns the documented `split_offset` boundary for one ordinary
/// 1500-byte IPv4 frame; offsets above it are reported as possibly inert.
///
/// `tls_split` and `tls_fake_sni` subtract the record header and its required
/// tail; `http_host_split` counts from the TCP payload and uses the payload
/// boundary.
fn typical_split_offset_max(id: &str) -> u64 {
    if matches!(id, "tls_split" | "tls_multidisorder" | "tls_fake_sni") {
        TLS_SPLIT_OFFSET_USEFUL_MAX
    } else {
        TYPICAL_SPLIT_OFFSET_MAX
    }
}

enum ParameterKind {
    Integer { min: u64, max: u64 },
    SignedInteger { min: i64, max: i64 },
    Boolean,
    Domain,
    DomainList { max: usize },
    SplitPosition,
    SplitPositionList,
    Enum { allowed: &'static [&'static str] },
}

struct ParameterSpec {
    name: &'static str,
    kind: ParameterKind,
    required: bool,
}

const TLS_SPLIT_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "split_offset",
        kind: ParameterKind::Integer {
            min: 1,
            max: TLS_RECORD_SPLIT_MAX,
        },
        // Exactly one split form is required; the cross-field rule below
        // reports a missing pair, so neither field is individually required.
        required: false,
    },
    ParameterSpec {
        name: "split_positions",
        kind: ParameterKind::SplitPositionList,
        required: false,
    },
    ParameterSpec {
        name: "disorder",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "seqovl",
        kind: ParameterKind::Integer {
            min: 0,
            max: MAX_SEQOVL,
        },
        required: false,
    },
    ParameterSpec {
        name: "seqovl_pattern",
        kind: ParameterKind::Enum {
            allowed: &SEQOVL_PATTERN_NAMES,
        },
        required: false,
    },
    ParameterSpec {
        name: "randomize_split",
        kind: ParameterKind::Boolean,
        required: false,
    },
];

const TLS_FAKE_SNI_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "fake_host",
        kind: ParameterKind::Domain,
        required: false,
    },
    ParameterSpec {
        name: "sni",
        kind: ParameterKind::Domain,
        required: false,
    },
    ParameterSpec {
        name: "ttl",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_TTL,
        },
        required: true,
    },
    ParameterSpec {
        name: "repeats",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_REPEATS,
        },
        required: false,
    },
    ParameterSpec {
        name: "seq_offset",
        kind: ParameterKind::Integer {
            min: 0,
            max: FAKE_TLS_MAX_SEQ_OFFSET,
        },
        required: false,
    },
    ParameterSpec {
        name: "split_offset",
        kind: ParameterKind::Integer {
            min: 1,
            max: TLS_RECORD_SPLIT_MAX,
        },
        required: false,
    },
    ParameterSpec {
        name: "split_positions",
        kind: ParameterKind::SplitPositionList,
        required: false,
    },
    ParameterSpec {
        name: "disorder",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "seqovl",
        kind: ParameterKind::Integer {
            min: 0,
            max: MAX_SEQOVL,
        },
        required: false,
    },
    ParameterSpec {
        name: "rnd",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "dupsid",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "rndsni",
        kind: ParameterKind::DomainList {
            max: MAX_RNDSNI_NAMES,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_md5",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "tcp_ts_up",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "ack_offset",
        kind: ParameterKind::SignedInteger {
            min: -FAKE_TLS_MAX_ACK_OFFSET,
            max: FAKE_TLS_MAX_ACK_OFFSET,
        },
        required: false,
    },
    ParameterSpec {
        name: "ip_id_zero",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "badsum",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_delta",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_DELTA,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_min",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MIN,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_max",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MAX,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_ts_offset",
        kind: ParameterKind::SignedInteger {
            min: -2_147_483_648,
            max: 2_147_483_647,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_seq_offset",
        kind: ParameterKind::SignedInteger {
            min: -2_147_483_648,
            max: 2_147_483_647,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_flags_unset_ack",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "fake_template",
        kind: ParameterKind::Enum {
            allowed: &FAKE_TEMPLATE_NAMES,
        },
        required: false,
    },
];

const HTTP_HOST_SPLIT_PARAMETERS: &[ParameterSpec] = &[ParameterSpec {
    name: "split_offset",
    kind: ParameterKind::Integer {
        min: 1,
        max: TCP_SPLIT_MAX,
    },
    required: true,
}];

/// Parameters accepted by one typed `fake` step.
///
/// The legacy `tls_fake_sni` profile may also carry split parameters; in a
/// composed profile those belong to the `split` step, so they are reported as
/// unknown here instead of silently disabling a parameter.
const FAKE_STEP_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "fake_host",
        kind: ParameterKind::Domain,
        required: false,
    },
    ParameterSpec {
        name: "sni",
        kind: ParameterKind::Domain,
        required: false,
    },
    ParameterSpec {
        name: "ttl",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_TTL,
        },
        required: true,
    },
    ParameterSpec {
        name: "repeats",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_REPEATS,
        },
        required: false,
    },
    ParameterSpec {
        name: "seq_offset",
        kind: ParameterKind::Integer {
            min: 0,
            max: FAKE_TLS_MAX_SEQ_OFFSET,
        },
        required: false,
    },
    ParameterSpec {
        name: "rnd",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "dupsid",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "rndsni",
        kind: ParameterKind::DomainList {
            max: MAX_RNDSNI_NAMES,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_md5",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "tcp_ts_up",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "ack_offset",
        kind: ParameterKind::SignedInteger {
            min: -FAKE_TLS_MAX_ACK_OFFSET,
            max: FAKE_TLS_MAX_ACK_OFFSET,
        },
        required: false,
    },
    ParameterSpec {
        name: "ip_id_zero",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "badsum",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_delta",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_DELTA,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_min",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MIN,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_max",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MAX,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_ts_offset",
        kind: ParameterKind::SignedInteger {
            min: -2_147_483_648,
            max: 2_147_483_647,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_seq_offset",
        kind: ParameterKind::SignedInteger {
            min: -2_147_483_648,
            max: 2_147_483_647,
        },
        required: false,
    },
    ParameterSpec {
        name: "tcp_flags_unset_ack",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "fake_template",
        kind: ParameterKind::Enum {
            allowed: &FAKE_TEMPLATE_NAMES,
        },
        required: false,
    },
];

const SYNDATA_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "fake_host",
        kind: ParameterKind::Domain,
        required: false,
    },
    ParameterSpec {
        name: "payload_len",
        kind: ParameterKind::Integer { min: 1, max: 1_200 },
        required: false,
    },
    ParameterSpec {
        name: "max_mtu",
        kind: ParameterKind::Integer {
            min: 68,
            max: 65_535,
        },
        required: false,
    },
];

const UDPLEN_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "increment",
        kind: ParameterKind::Integer { min: 2, max: 64 },
        required: true,
    },
    ParameterSpec {
        name: "max_mtu",
        kind: ParameterKind::Integer {
            min: 576,
            max: 65_535,
        },
        required: false,
    },
];

const IPFRAG_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "pos_tcp",
        kind: ParameterKind::Integer {
            min: 24,
            max: 1_400,
        },
        required: false,
    },
    ParameterSpec {
        name: "pos_udp",
        kind: ParameterKind::Integer { min: 8, max: 1_400 },
        required: false,
    },
    ParameterSpec {
        name: "disorder",
        kind: ParameterKind::Boolean,
        required: false,
    },
];

const HOSTFAKESPLIT_PARAMETERS: &[ParameterSpec] = &[
    ParameterSpec {
        name: "fake_host",
        kind: ParameterKind::Domain,
        required: true,
    },
    ParameterSpec {
        name: "ttl",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_TTL,
        },
        required: true,
    },
    ParameterSpec {
        name: "auto_ttl_delta",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_DELTA,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_min",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MIN,
        },
        required: false,
    },
    ParameterSpec {
        name: "auto_ttl_max",
        kind: ParameterKind::Integer {
            min: 1,
            max: FAKE_TLS_MAX_AUTO_TTL_MAX,
        },
        required: false,
    },
    ParameterSpec {
        name: "midhost",
        kind: ParameterKind::SplitPosition,
        required: false,
    },
    ParameterSpec {
        name: "disorder_after",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "altorder",
        kind: ParameterKind::Integer { min: 0, max: 1 },
        required: false,
    },
    ParameterSpec {
        name: "nofake2",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "badsum",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "tcp_md5",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "ip_id_zero",
        kind: ParameterKind::Boolean,
        required: false,
    },
    ParameterSpec {
        name: "ack_offset",
        kind: ParameterKind::SignedInteger {
            min: -FAKE_TLS_MAX_ACK_OFFSET,
            max: FAKE_TLS_MAX_ACK_OFFSET,
        },
        required: false,
    },
];

/// Returns the parameter schema of one typed step kind.
fn step_parameter_specs(kind: &str) -> Option<&'static [ParameterSpec]> {
    match kind {
        "fake" => Some(FAKE_STEP_PARAMETERS),
        // A split step carries exactly the TLS record split parameters,
        // including the M5 disorder/seqovl pair.
        "split" => Some(TLS_SPLIT_PARAMETERS),
        "hostfakesplit" => Some(HOSTFAKESPLIT_PARAMETERS),
        "syndata" => Some(SYNDATA_PARAMETERS),
        "udplen" => Some(UDPLEN_PARAMETERS),
        "ipfrag" => Some(IPFRAG_PARAMETERS),
        _ => None,
    }
}

/// Returns the parameter names accepted by one typed strategy step kind.
///
/// The runtime builder uses the same list as validation, so a step parameter
/// unknown to the validator is also rejected before it can be ignored.
#[must_use]
pub fn strategy_step_parameter_names(kind: &str) -> Option<Vec<&'static str>> {
    step_parameter_specs(kind).map(|specs| specs.iter().map(|spec| spec.name).collect())
}

/// Registry of profiles implemented by the adpi-strategies crate.
///
/// An id outside this list fails validation instead of being accepted and then
/// silently ignored by the runtime. tls_disorder and repeat are therefore
/// unavailable until a strategy actually consumes them; their diagnostics use
/// the retired-name hints below.
fn parameter_specs(id: &str) -> Option<&'static [ParameterSpec]> {
    match id {
        // tls_multidisorder is the same wire transform as tls_split; only the
        // disorder parameter differs, and it lives in the shared parameter set.
        "tls_split" | "tls_multidisorder" => Some(TLS_SPLIT_PARAMETERS),
        "tls_fake_sni" => Some(TLS_FAKE_SNI_PARAMETERS),
        "tls_hostfakesplit" => Some(HOSTFAKESPLIT_PARAMETERS),
        "tls_syndata" => Some(SYNDATA_PARAMETERS),
        "http_host_split" => Some(HTTP_HOST_SPLIT_PARAMETERS),
        _ => None,
    }
}

/// Strategy ids that appeared in the earlier alpha catalog but never had a
/// runtime implementation.
///
/// Validation still fails closed for them, but the diagnostic names the
/// compatibility break instead of reporting a generic unknown id, because the
/// previously shipped `strategies.toml` declared `tls_disorder`.
const RETIRED_STRATEGY_IDS: &[(&str, &str)] = &[(
    "tls_disorder",
    "tls_disorder was listed in the earlier alpha catalog but never had a runtime implementation, so it never changed traffic; remove the strategy and its strategy_candidates entries",
)];

/// Parameters that the earlier alpha schema accepted but never implemented.
/// Removing them preserves behaviour because they never affected a packet.
const RETIRED_PARAMETERS: &[(&str, &str)] = &[(
    "repeat",
    "repeat was accepted by the earlier alpha schema but never implemented; removing it does not change behaviour",
)];

/// Returns the compatibility explanation for a retired strategy id.
fn retired_strategy_hint(id: &str) -> Option<&'static str> {
    RETIRED_STRATEGY_IDS
        .iter()
        .find(|(retired, _)| *retired == id)
        .map(|(_, hint)| *hint)
}

/// Returns the compatibility explanation for a retired parameter name.
fn retired_parameter_hint(name: &str) -> Option<&'static str> {
    RETIRED_PARAMETERS
        .iter()
        .find(|(retired, _)| *retired == name)
        .map(|(_, hint)| *hint)
}

fn validate_parameters(
    index: usize,
    strategy: &StrategyConfig,
    specs: &[ParameterSpec],
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    for (name, value) in &strategy.parameters {
        if contains_non_finite(value) {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                parameter_field(index, name),
                format!("parameter {name} must be a finite value"),
            );
        }
        if !specs.iter().any(|spec| spec.name == name) {
            let expected: Vec<&str> = specs.iter().map(|spec| spec.name).collect();
            let mut message = format!(
                "parameter {name} is not supported by {}; expected {}",
                strategy.id,
                expected.join(", ")
            );
            if let Some(hint) = retired_parameter_hint(name) {
                message.push_str(": ");
                message.push_str(hint);
            }
            push(
                issues,
                ValidationCode::UnknownStrategyParameter,
                parameter_field(index, name),
                message,
            );
        }
    }

    validate_cross_field_parameters(index, strategy, issues);

    if strategy.id.as_str() == "tls_fake_sni" {
        // The decoy alone only helps the first packets; without a split the
        // real ClientHello stays whole and a reassembling DPI keeps its SNI.
        let repeats = strategy
            .parameters
            .get("repeats")
            .and_then(toml::Value::as_integer)
            .unwrap_or(1);
        let seq_offset = strategy
            .parameters
            .get("seq_offset")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        let has_split = strategy.parameters.contains_key("split_offset")
            || strategy.parameters.contains_key("split_positions");
        if (repeats > 1 || seq_offset > 0) && !has_split {
            warnings.push(ConfigWarning::new(
                "strategy.fake_tls_without_split",
                format!(
                    "strategy {} enables repeats/seq_offset without split_offset or split_positions; the real ClientHello stays whole, so a reassembling DPI still reads its SNI",
                    strategy.id
                ),
            ));
        }
    }

    for spec in specs {
        match strategy.parameters.get(spec.name) {
            None if spec.required => push(
                issues,
                ValidationCode::MissingStrategyParameter,
                parameter_field(index, spec.name),
                format!(
                    "required parameter {} is missing for strategy {}",
                    spec.name, strategy.id
                ),
            ),
            None => {}
            Some(value) => {
                validate_parameter_value(
                    parameter_field(index, spec.name),
                    strategy.id.as_str(),
                    SplitAdvisory {
                        kind: strategy.id.as_str(),
                        emits_fakes: strategy.id.as_str() == "tls_fake_sni",
                    },
                    spec,
                    value,
                    issues,
                    warnings,
                );
            }
        }
    }
}

/// Applies rules that span more than one parameter of the same profile.
///
/// The split forms are mutually exclusive because both describe the same real
/// ClientHello boundary. tls_split and tls_multidisorder need exactly one of
/// them; tls_fake_sni
/// accepts neither, but its enabled profile needs exactly one fake SNI source
/// and cannot combine the explicit sni with the rndsni rotation list.
/// Возвращает имена позиций, если `split_positions` — массив строк.
fn split_position_names(value: &toml::Value) -> Option<Vec<&str>> {
    value
        .as_array()?
        .iter()
        .map(toml::Value::as_str)
        .collect::<Option<Vec<_>>>()
}

/// Проверяет, что `randomize_split` опирается на позицию `sni`.
fn validate_randomize_split(
    parameters: &StrategyParameters,
    field: String,
    issues: &mut Vec<ValidationIssue>,
) {
    let enabled = parameters
        .get("randomize_split")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    if !enabled {
        return;
    }
    let message = if !parameters.contains_key("split_positions") {
        Some("randomize_split requires split_positions with the sni position; a numeric split_offset has no SNI anchor")
    } else {
        match parameters
            .get("split_positions")
            .and_then(split_position_names)
        {
            Some(names) if !names.contains(&"sni") => {
                Some("randomize_split requires the sni split position")
            }
            _ => None,
        }
    };
    if let Some(message) = message {
        push(
            issues,
            ValidationCode::InvalidStrategyParameter,
            field,
            message,
        );
    }
}

fn validate_seqovl_pattern(
    parameters: &StrategyParameters,
    seqovl: i64,
    field: String,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(pattern) = parameters
        .get("seqovl_pattern")
        .and_then(toml::Value::as_str)
    {
        if pattern != "real" && seqovl <= 0 {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                "seqovl_pattern requires seqovl greater than zero when not set to \"real\"",
            );
        }
    }
}

/// Validates `auto_ttl_*` parameter combinations for both flat `tls_fake_sni`
/// profiles and typed `fake` steps.
fn validate_auto_ttl_parameters(
    parameters: &StrategyParameters,
    field_prefix: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    let has_delta = parameters.contains_key("auto_ttl_delta");
    let min = parameters
        .get("auto_ttl_min")
        .and_then(toml::Value::as_integer);
    let max = parameters
        .get("auto_ttl_max")
        .and_then(toml::Value::as_integer);

    if !has_delta
        && (parameters.contains_key("auto_ttl_min") || parameters.contains_key("auto_ttl_max"))
    {
        push(
            issues,
            ValidationCode::MissingStrategyParameter,
            format!("{field_prefix}.auto_ttl_delta"),
            "auto_ttl_min and auto_ttl_max require auto_ttl_delta",
        );
    }

    if let (Some(min), Some(max)) = (min, max) {
        if min > max {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{field_prefix}.auto_ttl_min"),
                format!("auto_ttl_min ({min}) must not exceed auto_ttl_max ({max})"),
            );
        }
        return;
    }

    if let Some(min) = min {
        if (1..=i64::try_from(FAKE_TLS_MAX_AUTO_TTL_MIN).unwrap_or(16)).contains(&min)
            && min > FAKE_TLS_DEFAULT_AUTO_TTL_MAX
        {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{field_prefix}.auto_ttl_min"),
                format!(
                    "auto_ttl_min ({min}) exceeds the default auto_ttl_max ({FAKE_TLS_DEFAULT_AUTO_TTL_MAX}); set auto_ttl_max explicitly"
                ),
            );
        }
    }

    if let Some(max) = max {
        if (1..=i64::try_from(FAKE_TLS_MAX_AUTO_TTL_MAX).unwrap_or(32)).contains(&max)
            && max < FAKE_TLS_DEFAULT_AUTO_TTL_MIN
        {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                format!("{field_prefix}.auto_ttl_max"),
                format!(
                    "auto_ttl_max ({max}) is less than the default auto_ttl_min ({FAKE_TLS_DEFAULT_AUTO_TTL_MIN}); set auto_ttl_min explicitly"
                ),
            );
        }
    }
}

fn validate_cross_field_parameters(
    index: usize,
    strategy: &StrategyConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let has = |name: &str| strategy.parameters.contains_key(name);
    let both_splits = has("split_offset") && has("split_positions");

    match strategy.id.as_str() {
        "tls_split" | "tls_multidisorder" => {
            if both_splits {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    parameter_field(index, "split_positions"),
                    "split_offset and split_positions are mutually exclusive; keep only one split form",
                );
            } else if !has("split_offset") && !has("split_positions") {
                push(
                    issues,
                    ValidationCode::MissingStrategyParameter,
                    parameter_field(index, "split_offset"),
                    format!(
                        "strategy {} requires either split_offset or split_positions",
                        strategy.id
                    ),
                );
            }
            validate_randomize_split(
                &strategy.parameters,
                parameter_field(index, "randomize_split"),
                issues,
            );
        }
        "tls_fake_sni" => {
            if both_splits {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    parameter_field(index, "split_positions"),
                    "split_offset and split_positions are mutually exclusive; keep only one split form",
                );
            }
            if strategy.enabled {
                match (has("fake_host"), has("sni")) {
                    (false, false) => push(
                        issues,
                        ValidationCode::MissingStrategyParameter,
                        parameter_field(index, "fake_host"),
                        "strategy tls_fake_sni requires exactly one of fake_host or sni",
                    ),
                    (true, true) => push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        parameter_field(index, "sni"),
                        "fake_host and sni are mutually exclusive; keep only one fake SNI source",
                    ),
                    _ => {}
                }
            }
            if has("sni") && has("rndsni") {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    parameter_field(index, "rndsni"),
                    "sni and rndsni are mutually exclusive; rndsni already supplies every fake name",
                );
            }
            validate_auto_ttl_parameters(
                &strategy.parameters,
                &format!("strategies[{index}].parameters"),
                issues,
            );
            let seq_offset = strategy
                .parameters
                .get("seq_offset")
                .and_then(toml::Value::as_integer)
                .unwrap_or(0);
            if has("tcp_seq_offset") && seq_offset > 0 {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    parameter_field(index, "tcp_seq_offset"),
                    "tcp_seq_offset and seq_offset > 0 are mutually exclusive",
                );
            }
        }
        "tls_hostfakesplit" => {
            validate_auto_ttl_parameters(
                &strategy.parameters,
                &format!("strategies[{index}].parameters"),
                issues,
            );
        }
        "tls_syndata" => {
            if strategy.risk != crate::schema::RiskLevel::High {
                push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    format!("strategies[{index}].risk"),
                    "tls_syndata must declare risk = \"high\"",
                );
            }
            match (has("fake_host"), has("payload_len")) {
                (false, false) => push(
                    issues,
                    ValidationCode::MissingStrategyParameter,
                    parameter_field(index, "fake_host"),
                    "strategy tls_syndata requires exactly one of fake_host or payload_len",
                ),
                (true, true) => push(
                    issues,
                    ValidationCode::InvalidStrategyParameter,
                    parameter_field(index, "payload_len"),
                    "fake_host and payload_len are mutually exclusive in tls_syndata",
                ),
                _ => {}
            }
        }
        _ => {}
    }

    // Sequence overlap only makes sense when the real ClientHello is actually
    // fragmented; a profile without a split would accept the parameter and
    // then send a whole segment, silently dropping the configured overlap.
    if matches!(
        strategy.id.as_str(),
        "tls_split" | "tls_multidisorder" | "tls_fake_sni"
    ) {
        let seqovl = strategy
            .parameters
            .get("seqovl")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        if seqovl > 0 && !has("split_offset") && !has("split_positions") {
            push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                parameter_field(index, "seqovl"),
                "seqovl requires a real split (split_offset or split_positions); without one the ClientHello stays whole",
            );
        }
        if matches!(strategy.id.as_str(), "tls_split" | "tls_multidisorder") {
            validate_seqovl_pattern(
                &strategy.parameters,
                seqovl,
                parameter_field(index, "seqovl_pattern"),
                issues,
            );
        }
    }
}

/// What a split-offset advisory may promise about the profile output.
#[derive(Clone, Copy)]
struct SplitAdvisory<'a> {
    /// Offset kind used to pick the advisory MTU.
    kind: &'a str,
    /// Whether a fake step still runs when the split offset is inert.
    emits_fakes: bool,
}

fn validate_parameter_value(
    field: String,
    strategy_id: &str,
    advisory: SplitAdvisory<'_>,
    spec: &ParameterSpec,
    value: &toml::Value,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<ConfigWarning>,
) {
    match &spec.kind {
        ParameterKind::Integer { min, max } => match value {
            toml::Value::Integer(number) => {
                let in_range =
                    u64::try_from(*number).is_ok_and(|number| (*min..=*max).contains(&number));
                if !in_range {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field,
                        format!(
                            "parameter {} must be an integer between {min} and {max}, found {number}",
                            spec.name
                        ),
                    );
                } else if spec.name == "split_offset"
                    && u64::try_from(*number)
                        .is_ok_and(|offset| offset > typical_split_offset_max(advisory.kind))
                {
                    let limit = typical_split_offset_max(advisory.kind);
                    // A composed profile can carry a fake step next to the
                    // split, so the advisory must follow the profile shape and
                    // not the split kind alone.
                    let effect = if advisory.emits_fakes {
                        "on ordinary paths only the split is inert; the fake ClientHello copies are still emitted"
                    } else {
                        "on ordinary paths the offset is inert and the strategy falls back to direct"
                    };
                    warnings.push(ConfigWarning::new(
                        "strategy.split_offset_above_typical_mtu",
                        format!(
                            "strategy {strategy_id} split_offset {number} exceeds the {limit}-byte limit for one ordinary 1500-byte MTU payload; {effect}"
                        ),
                    ));
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be an integer between {min} and {max}, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::SignedInteger { min, max } => match value {
            toml::Value::Integer(number) => {
                if !(*min..=*max).contains(number) {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field,
                        format!(
                            "parameter {} must be an integer between {min} and {max}, found {number}",
                            spec.name
                        ),
                    );
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be an integer between {min} and {max}, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::Boolean => match value {
            toml::Value::Boolean(_) => {}
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be a boolean, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::DomainList { max } => match value {
            toml::Value::Array(items) => {
                if items.is_empty() {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field.clone(),
                        format!("parameter {} must contain at least one domain", spec.name),
                    );
                } else if items.len() > *max {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field.clone(),
                        format!(
                            "parameter {} accepts at most {max} domains, found {}",
                            spec.name,
                            items.len()
                        ),
                    );
                }
                for (position, item) in items.iter().enumerate() {
                    let element_field = format!("{field}[{position}]");
                    match item {
                        toml::Value::String(text) => {
                            if let Err(error) = DomainName::parse(text) {
                                push(
                                    issues,
                                    ValidationCode::InvalidStrategyParameter,
                                    element_field,
                                    format!(
                                        "parameter {} domain {position} is not valid: {error}",
                                        spec.name
                                    ),
                                );
                            }
                        }
                        other => push(
                            issues,
                            ValidationCode::InvalidStrategyParameter,
                            element_field,
                            format!(
                                "parameter {} must contain domain strings, found {}",
                                spec.name,
                                toml_type(other)
                            ),
                        ),
                    }
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be an array of domains, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::SplitPosition => match value {
            toml::Value::String(name) => {
                if !is_known_split_position(name) {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field,
                        format!(
                            "split position {name:?} is unknown; expected one of {} with an optional +N/-N suffix up to {MAX_SPLIT_POSITION_DELTA}",
                            SPLIT_POSITION_NAMES.join(", ")
                        ),
                    );
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be a split position string, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::Enum { allowed } => match value {
            toml::Value::String(text) => {
                if !allowed.contains(&text.as_str()) {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field,
                        format!(
                            "parameter {} value {text:?} is unknown; expected one of {}",
                            spec.name,
                            allowed.join(", ")
                        ),
                    );
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be a string ({}), found {}",
                    spec.name,
                    allowed.join(", "),
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::SplitPositionList => match value {
            toml::Value::Array(items) => {
                if items.is_empty() {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field.clone(),
                        format!(
                            "parameter {} must list at least one split position",
                            spec.name
                        ),
                    );
                } else if items.len() > MAX_SPLIT_POSITIONS {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field.clone(),
                        format!(
                            "parameter {} accepts at most {MAX_SPLIT_POSITIONS} positions, found {}",
                            spec.name,
                            items.len()
                        ),
                    );
                }
                let mut seen = BTreeSet::new();
                for (position, item) in items.iter().enumerate() {
                    let element_field = format!("{field}[{position}]");
                    match item {
                        toml::Value::String(name) => {
                            if !is_known_split_position(name) {
                                push(
                                    issues,
                                    ValidationCode::InvalidStrategyParameter,
                                    element_field,
                                    format!(
                                        "split position {name:?} is unknown; expected one of {} with an optional +N/-N suffix up to {MAX_SPLIT_POSITION_DELTA}",
                                        SPLIT_POSITION_NAMES.join(", ")
                                    ),
                                );
                            } else if !seen.insert(name.as_str()) {
                                push(
                                    issues,
                                    ValidationCode::InvalidStrategyParameter,
                                    element_field,
                                    format!("split position {name} is listed more than once"),
                                );
                            }
                        }
                        other => push(
                            issues,
                            ValidationCode::InvalidStrategyParameter,
                            element_field,
                            format!(
                                "split position must be a string, found {}",
                                toml_type(other)
                            ),
                        ),
                    }
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be an array of split position names, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
        ParameterKind::Domain => match value {
            toml::Value::String(text) => {
                if let Err(error) = DomainName::parse(text) {
                    push(
                        issues,
                        ValidationCode::InvalidStrategyParameter,
                        field,
                        format!("parameter {} is not a valid domain: {error}", spec.name),
                    );
                }
            }
            other => push(
                issues,
                ValidationCode::InvalidStrategyParameter,
                field,
                format!(
                    "parameter {} must be a domain string, found {}",
                    spec.name,
                    toml_type(other)
                ),
            ),
        },
    }
}

fn parameter_field(index: usize, name: &str) -> String {
    format!("strategies[{index}].parameters.{name}")
}

fn toml_type(value: &toml::Value) -> &'static str {
    match value {
        toml::Value::String(_) => "a string",
        toml::Value::Integer(_) => "an integer",
        toml::Value::Float(_) => "a float",
        toml::Value::Boolean(_) => "a boolean",
        toml::Value::Datetime(_) => "a datetime",
        toml::Value::Array(_) => "an array",
        toml::Value::Table(_) => "a table",
    }
}

fn contains_non_finite(value: &toml::Value) -> bool {
    match value {
        toml::Value::Float(number) => !number.is_finite(),
        toml::Value::Array(items) => items.iter().any(contains_non_finite),
        toml::Value::Table(table) => table.values().any(contains_non_finite),
        _ => false,
    }
}

pub(crate) fn validate_unique_patterns(domains: &[DomainRule]) -> Result<(), ValidationError> {
    let mut issues = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, rule) in domains.iter().enumerate() {
        check_duplicate_pattern(&mut issues, &mut seen, index, rule);
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(ValidationError { issues })
    }
}

fn check_duplicate_pattern<'a>(
    issues: &mut Vec<ValidationIssue>,
    seen: &mut BTreeSet<&'a str>,
    index: usize,
    rule: &'a DomainRule,
) {
    if !seen.insert(rule.pattern.as_str()) {
        push(
            issues,
            ValidationCode::DuplicatePattern,
            format!("domains[{index}].pattern"),
            format!("rule pattern {:?} is declared more than once", rule.pattern),
        );
    }
}

fn validate_domains(
    domains: &[DomainRule],
    strategies: &[StrategyConfig],
    issues: &mut Vec<ValidationIssue>,
) {
    let known: BTreeSet<&str> = strategies.iter().map(|item| item.id.as_str()).collect();
    let enabled: BTreeSet<&str> = strategies
        .iter()
        .filter(|item| item.enabled)
        .map(|item| item.id.as_str())
        .collect();

    let mut allow_rules = 0_usize;
    let mut seen_patterns = BTreeSet::new();
    for (index, rule) in domains.iter().enumerate() {
        check_duplicate_pattern(issues, &mut seen_patterns, index, rule);
        if !valid_rule_pattern(&rule.pattern) {
            push(
                issues,
                ValidationCode::InvalidPattern,
                format!("domains[{index}].pattern"),
                format!(
                    "rule pattern {:?} is not an exact domain, a leading wildcard suffix or an IPv4 CIDR",
                    rule.pattern
                ),
            );
        }
        if rule.pattern.contains('/') && !rule.exclusions.is_empty() {
            push(
                issues,
                ValidationCode::InvalidPattern,
                format!("domains[{index}].exclusions"),
                "an IPv4 CIDR rule cannot list domain exclusions; add a separate exclude rule with a CIDR pattern",
            );
        }
        if rule.action == RuleAction::Exclude && !rule.exclusions.is_empty() {
            push(
                issues,
                ValidationCode::InvalidPattern,
                format!("domains[{index}].exclusions"),
                "an exclude rule cannot list exclusions; list every excluded pattern as its own rule",
            );
        }
        if rule.action == RuleAction::Exclude && rule.quic_action.is_some() {
            push(
                issues,
                ValidationCode::InvalidPattern,
                format!("domains[{index}].quic_action"),
                "an exclude rule cannot specify quic_action",
            );
        }
        if let Some(group) = rule.group.as_deref() {
            if !valid_group_name(group) {
                push(
                    issues,
                    ValidationCode::InvalidPattern,
                    format!("domains[{index}].group"),
                    format!(
                        "rule group {group:?} must be non-empty ASCII alphanumeric with optional '.', '-' and no whitespace"
                    ),
                );
            }
        }

        if rule.action == RuleAction::Allow {
            allow_rules += 1;
            if rule.strategy_candidates.is_empty() {
                push(
                    issues,
                    ValidationCode::MissingStrategyCandidates,
                    format!("domains[{index}].strategy_candidates"),
                    "an allow rule must list at least one strategy candidate",
                );
            }
        }

        for (candidate_index, candidate) in rule.strategy_candidates.iter().enumerate() {
            let field = format!("domains[{index}].strategy_candidates[{candidate_index}]");
            if !known.contains(candidate.as_str()) {
                let mut message = format!(
                    "strategy {} is not present in strategies.toml",
                    candidate.as_str()
                );
                if let Some(hint) = retired_strategy_hint(candidate.as_str()) {
                    message.push_str(": ");
                    message.push_str(hint);
                }
                push(issues, ValidationCode::UnknownStrategy, field, message);
            } else if !enabled.contains(candidate.as_str()) {
                push(
                    issues,
                    ValidationCode::UnknownStrategy,
                    field,
                    format!("strategy {} is disabled", candidate.as_str()),
                );
            }
        }

        for (exclusion_index, exclusion) in rule.exclusions.iter().enumerate() {
            if !valid_domain_pattern(exclusion) {
                let message = if exclusion.contains('/') {
                    "exclusion patterns must be exact domains or leading wildcards; add a separate exclude rule with a CIDR pattern".to_owned()
                } else {
                    format!("domain pattern {exclusion:?} is not valid")
                };
                push(
                    issues,
                    ValidationCode::InvalidPattern,
                    format!("domains[{index}].exclusions[{exclusion_index}]"),
                    message,
                );
            }
        }
    }

    if allow_rules == 0 {
        push(
            issues,
            ValidationCode::EmptyAllowlist,
            "domains",
            "at least one allow rule is required; unknown domains stay direct",
        );
    }
}

fn valid_strategy_id(id: &str) -> bool {
    !id.is_empty()
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

fn push(
    issues: &mut Vec<ValidationIssue>,
    code: ValidationCode,
    field: impl Into<String>,
    message: impl Into<String>,
) {
    issues.push(ValidationIssue {
        code,
        field: field.into(),
        message: message.into(),
    });
}

fn push_threshold<T: fmt::Display>(
    issues: &mut Vec<ValidationIssue>,
    field: impl Into<String>,
    value: T,
    min: T,
    max: T,
) {
    push(
        issues,
        ValidationCode::ThresholdOutOfRange,
        field,
        format!("value {value} must be between {min} and {max}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pin_host_requires_dot_and_rejects_ip_literals() {
        assert!(valid_pin_host("example.com"));
        assert!(valid_pin_host("sub.example.com"));
        assert!(!valid_pin_host("localhost"));
        assert!(!valid_pin_host("127.0.0.1"));
        assert!(!valid_pin_host("198.51.100.1"));
        assert!(!valid_pin_host("::1"));
    }

    #[test]
    fn dns_pin_static_hosts_rejects_disallowed_ipv4_addresses() {
        for raw_ip in [
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "169.254.1.1",
        ] {
            let mut service = crate::schema::ServiceConfig::default();
            service.dns_pin.enabled = true;
            service.dns_pin.static_hosts.insert(
                "example.com".to_owned(),
                raw_ip.parse().expect("valid ipv4"),
            );
            let mut issues = Vec::new();
            validate_dns_pin(&service, &mut issues);
            assert!(
                issues
                    .iter()
                    .any(|issue| issue.field == "service.dns_pin.static_hosts"),
                "expected {raw_ip} to be rejected"
            );
        }

        // Public/documentation IPv4 address is allowed.
        let mut service = crate::schema::ServiceConfig::default();
        service.dns_pin.enabled = true;
        service
            .dns_pin
            .static_hosts
            .insert("example.com".to_owned(), "93.184.216.34".parse().unwrap());
        let mut issues = Vec::new();
        validate_dns_pin(&service, &mut issues);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
    }
}
