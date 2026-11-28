//! Semantic validation for a candidate configuration bundle.
//!
//! Validation runs before any file is replaced. It rejects unsupported schema
//! versions, unsafe MVP settings, out-of-range thresholds, an empty allowlist
//! and domain rules that reference unknown or disabled strategies.

use std::collections::BTreeSet;
use std::fmt;

use crate::schema::{
    valid_domain_pattern, ConfigBundle, DomainRule, StrategyConfig, UpdateMode, UpdateSource,
    MVP_TCP_PORTS, SCHEMA_VERSION,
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
    /// IPv4 TCP only is required; UDP, QUIC or IPv6 were requested.
    UnsafeTransport,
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
/// Returns no warnings for schema version 1; warnings are reserved for future
/// migration steps that preserve behaviour while modernising a document.
pub fn validate_bundle(bundle: &ConfigBundle) -> Result<Vec<ConfigWarning>, ValidationError> {
    let mut issues = Vec::new();

    validate_service(bundle, &mut issues);
    validate_strategies(&bundle.strategies, &mut issues);
    validate_domains(&bundle.domains, &bundle.strategies, &mut issues);

    if issues.is_empty() {
        Ok(Vec::new())
    } else {
        Err(ValidationError { issues })
    }
}

fn validate_service(bundle: &ConfigBundle, issues: &mut Vec<ValidationIssue>) {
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
    if filter.ipv6 || filter.udp || filter.quic {
        push(
            issues,
            ValidationCode::UnsafeTransport,
            "service.filter",
            "IPv6, UDP and QUIC are excluded from the MVP",
        );
    }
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
        if !MVP_TCP_PORTS.contains(port) {
            push(
                issues,
                ValidationCode::InvalidFilter,
                "service.filter.ports",
                format!("port {port} is not part of the IPv4 TCP 80/443 MVP"),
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
            "automatic strategy switching is disabled until a separate command enables it",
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
    if !(1..=60).contains(&limits.max_switches_per_domain_per_hour) {
        push_threshold(
            issues,
            "service.limits.max_switches_per_domain_per_hour",
            limits.max_switches_per_domain_per_hour,
            1,
            60,
        );
    }
    if !(10..=3_600).contains(&limits.min_dwell_seconds) {
        push_threshold(
            issues,
            "service.limits.min_dwell_seconds",
            limits.min_dwell_seconds,
            10,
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
    if !(1..=3_600).contains(&breaker.cooldown_seconds) {
        push_threshold(
            issues,
            "service.breaker.cooldown_seconds",
            breaker.cooldown_seconds,
            1,
            3_600,
        );
    }
}

fn validate_strategies(strategies: &[StrategyConfig], issues: &mut Vec<ValidationIssue>) {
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
        if !seen.insert(strategy.id.as_str()) {
            push(
                issues,
                ValidationCode::DuplicateStrategy,
                field,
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
    for (index, rule) in domains.iter().enumerate() {
        if !valid_domain_pattern(&rule.pattern) {
            push(
                issues,
                ValidationCode::InvalidPattern,
                format!("domains[{index}].pattern"),
                format!("domain pattern {:?} is not valid", rule.pattern),
            );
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
                push(
                    issues,
                    ValidationCode::UnknownStrategy,
                    field,
                    format!(
                        "strategy {} is not present in strategies.toml",
                        candidate.as_str()
                    ),
                );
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
                push(
                    issues,
                    ValidationCode::InvalidPattern,
                    format!("domains[{index}].exclusions[{exclusion_index}]"),
                    format!("domain pattern {exclusion:?} is not valid"),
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
