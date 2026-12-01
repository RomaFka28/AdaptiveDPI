//! Policy snapshot types shared by the portable service and Windows adapter.

/// Number of rules the active selector can apply, by pattern kind.
///
/// The counts describe the snapshot that the packet thread installed, not the
/// latest desired configuration. They are additive diagnostics: every kind is
/// representable today, so a non-zero total never means a rule was skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleCounts {
    /// Exact domain allow rules.
    pub exact: usize,
    /// Leading-wildcard suffix allow rules.
    pub suffix: usize,
    /// IPv4 CIDR allow rules.
    pub ipv4: usize,
}

/// Version, skipped rules and applied rule counts of the active runtime policy,
/// read together.
///
/// Kept in an unconditionally compiled module so portable crates can name the
/// type without depending on the Windows-only production composition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Config-store version the policy was built from, when known.
    pub version: Option<u64>,
    /// Rules the active policy cannot represent and leaves direct.
    pub skipped_rules: Vec<String>,
    /// Applied exact, suffix and IPv4 rule counts.
    pub rule_counts: RuleCounts,
}
