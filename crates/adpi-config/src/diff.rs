//! Deterministic semantic diff between two [`ConfigBundle`] values.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{ConfigBundle, DomainRule, ServiceConfig, StrategyConfig};

/// Semantic difference between the active configuration bundle and a candidate.
///
/// Every list is sorted deterministically regardless of input ordering or map
/// iteration order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    /// Sorted list of changed `service.toml` section/field keys.
    pub service_changes: Vec<String>,
    /// Sorted strategy identifiers present only in the candidate.
    pub strategies_added: Vec<String>,
    /// Sorted strategy identifiers present only in the current bundle.
    pub strategies_removed: Vec<String>,
    /// Sorted strategy identifiers present in both bundles with different values.
    pub strategies_modified: Vec<String>,
    /// Sorted domain rule patterns present only in the candidate.
    pub domains_added: Vec<String>,
    /// Sorted domain rule patterns present only in the current bundle.
    pub domains_removed: Vec<String>,
    /// Sorted domain rule patterns present in both bundles with different values.
    pub domains_modified: Vec<String>,
    /// Sorted IPv4 CIDR rule patterns present only in the candidate.
    pub ip_rules_added: Vec<String>,
    /// Sorted IPv4 CIDR rule patterns present only in the current bundle.
    pub ip_rules_removed: Vec<String>,
    /// Sorted IPv4 CIDR rule patterns present in both bundles with different values.
    pub ip_rules_modified: Vec<String>,
    /// Whether applying the candidate invalidates learned runtime state.
    pub invalidates_learned_state: bool,
}

impl ConfigDiff {
    /// Returns `true` when there are no semantic differences between bundles.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.service_changes.is_empty()
            && self.strategies_added.is_empty()
            && self.strategies_removed.is_empty()
            && self.strategies_modified.is_empty()
            && self.domains_added.is_empty()
            && self.domains_removed.is_empty()
            && self.domains_modified.is_empty()
            && self.ip_rules_added.is_empty()
            && self.ip_rules_removed.is_empty()
            && self.ip_rules_modified.is_empty()
    }
}

/// Computes a deterministic semantic diff from `current` to `candidate`.
///
/// Rules containing `/` are classified as IPv4 CIDR rules (`ip_rules_*`),
/// matching [`crate::schema::canonical_rule_pattern`]; all other rules are
/// classified as domain rules (`domains_*`). Ordering of rules and strategies
/// in the input slices does not affect the output.
#[must_use]
pub fn diff_bundles(current: &ConfigBundle, candidate: &ConfigBundle) -> ConfigDiff {
    let service_changes = diff_service(&current.service, &candidate.service);
    let (strategies_added, strategies_removed, strategies_modified) =
        diff_strategies(&current.strategies, &candidate.strategies);
    let (domains_added, domains_removed, domains_modified) =
        diff_rules(&current.domains, &candidate.domains, false);
    let (ip_rules_added, ip_rules_removed, ip_rules_modified) =
        diff_rules(&current.domains, &candidate.domains, true);

    let mut diff = ConfigDiff {
        service_changes,
        strategies_added,
        strategies_removed,
        strategies_modified,
        domains_added,
        domains_removed,
        domains_modified,
        ip_rules_added,
        ip_rules_removed,
        ip_rules_modified,
        invalidates_learned_state: false,
    };
    diff.invalidates_learned_state = !diff.is_empty();
    diff
}

fn diff_service(current: &ServiceConfig, candidate: &ServiceConfig) -> Vec<String> {
    let mut changes = Vec::new();
    let mut push_if = |name: &str, changed: bool| {
        if changed {
            changes.push(name.to_owned());
        }
    };

    push_if("version", current.version != candidate.version);

    push_if("filter.ipv4", current.filter.ipv4 != candidate.filter.ipv4);
    push_if("filter.ipv6", current.filter.ipv6 != candidate.filter.ipv6);
    push_if("filter.tcp", current.filter.tcp != candidate.filter.tcp);
    push_if("filter.udp", current.filter.udp != candidate.filter.udp);
    push_if("filter.quic", current.filter.quic != candidate.filter.quic);
    push_if(
        "filter.narrow_inbound",
        current.filter.narrow_inbound != candidate.filter.narrow_inbound,
    );
    push_if(
        "filter.drop_injected_rst",
        current.filter.drop_injected_rst != candidate.filter.drop_injected_rst,
    );
    push_if(
        "filter.ports",
        current.filter.ports != candidate.filter.ports,
    );

    push_if(
        "quic.enabled",
        current.quic.enabled != candidate.quic.enabled,
    );
    push_if("quic.mode", current.quic.mode != candidate.quic.mode);
    push_if("quic.fake", current.quic.fake != candidate.quic.fake);
    push_if(
        "quic.fragment_bytes",
        current.quic.fragment_bytes != candidate.quic.fragment_bytes,
    );
    push_if(
        "quic.udp_silence_icmp",
        current.quic.udp_silence_icmp != candidate.quic.udp_silence_icmp,
    );

    push_if(
        "voice.enabled",
        current.voice.enabled != candidate.voice.enabled,
    );
    push_if("voice.fake", current.voice.fake != candidate.voice.fake);
    push_if(
        "voice.udplen_increment",
        current.voice.udplen_increment != candidate.voice.udplen_increment,
    );

    push_if(
        "dns_pin.enabled",
        current.dns_pin.enabled != candidate.dns_pin.enabled,
    );
    push_if(
        "dns_pin.hosts",
        current.dns_pin.hosts != candidate.dns_pin.hosts,
    );
    push_if(
        "dns_pin.refresh_seconds",
        current.dns_pin.refresh_seconds != candidate.dns_pin.refresh_seconds,
    );
    push_if(
        "dns_pin.auto",
        current.dns_pin.auto != candidate.dns_pin.auto,
    );
    push_if(
        "dns_pin.static_hosts",
        current.dns_pin.static_hosts != candidate.dns_pin.static_hosts,
    );
    push_if(
        "dns_pin.verify",
        current.dns_pin.verify != candidate.dns_pin.verify,
    );

    push_if(
        "queue.capacity",
        current.queue.capacity != candidate.queue.capacity,
    );
    push_if(
        "queue.batch_size",
        current.queue.batch_size != candidate.queue.batch_size,
    );
    push_if(
        "queue.max_wait_micros",
        current.queue.max_wait_micros != candidate.queue.max_wait_micros,
    );

    push_if(
        "limits.start_mode",
        current.limits.start_mode != candidate.limits.start_mode,
    );
    push_if(
        "limits.auto_switch",
        current.limits.auto_switch != candidate.limits.auto_switch,
    );
    push_if(
        "limits.passive_failover",
        current.limits.passive_failover != candidate.limits.passive_failover,
    );
    push_if(
        "limits.passive_failover_timeout_secs",
        current.limits.passive_failover_timeout_secs
            != candidate.limits.passive_failover_timeout_secs,
    );
    push_if(
        "limits.updates",
        current.limits.updates != candidate.limits.updates,
    );
    push_if(
        "limits.max_switches_per_domain_per_hour",
        current.limits.max_switches_per_domain_per_hour
            != candidate.limits.max_switches_per_domain_per_hour,
    );
    push_if(
        "limits.max_probes_per_domain_per_hour",
        current.limits.max_probes_per_domain_per_hour
            != candidate.limits.max_probes_per_domain_per_hour,
    );
    push_if(
        "limits.min_dwell_seconds",
        current.limits.min_dwell_seconds != candidate.limits.min_dwell_seconds,
    );
    push_if(
        "limits.handshake_budget_micros",
        current.limits.handshake_budget_micros != candidate.limits.handshake_budget_micros,
    );
    push_if(
        "limits.max_data_packets",
        current.limits.max_data_packets != candidate.limits.max_data_packets,
    );
    push_if(
        "limits.vpn_auto_pause",
        current.limits.vpn_auto_pause != candidate.limits.vpn_auto_pause,
    );

    push_if(
        "learning.passive_failover",
        current.learning.passive_failover != candidate.learning.passive_failover,
    );

    push_if(
        "breaker.failures",
        current.breaker.failures != candidate.breaker.failures,
    );
    push_if(
        "breaker.window_seconds",
        current.breaker.window_seconds != candidate.breaker.window_seconds,
    );
    push_if(
        "breaker.cooldown_seconds",
        current.breaker.cooldown_seconds != candidate.breaker.cooldown_seconds,
    );

    changes.sort();
    changes
}

fn diff_strategies(
    current: &[StrategyConfig],
    candidate: &[StrategyConfig],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut cur_map: BTreeMap<&str, Vec<&StrategyConfig>> = BTreeMap::new();
    for strategy in current {
        cur_map
            .entry(strategy.id.as_str())
            .or_default()
            .push(strategy);
    }

    let mut cand_map: BTreeMap<&str, Vec<&StrategyConfig>> = BTreeMap::new();
    for strategy in candidate {
        cand_map
            .entry(strategy.id.as_str())
            .or_default()
            .push(strategy);
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (id, cand_entries) in &cand_map {
        match cur_map.get(id) {
            None => added.push((*id).to_owned()),
            Some(cur_entries) if cur_entries != cand_entries => modified.push((*id).to_owned()),
            Some(_) => {}
        }
    }
    for id in cur_map.keys() {
        if !cand_map.contains_key(id) {
            removed.push((*id).to_owned());
        }
    }

    (added, removed, modified)
}

fn diff_rules(
    current: &[DomainRule],
    candidate: &[DomainRule],
    ip_rules: bool,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut cur_map: BTreeMap<&str, Vec<&DomainRule>> = BTreeMap::new();
    for rule in current {
        if rule.pattern.contains('/') == ip_rules {
            cur_map.entry(rule.pattern.as_str()).or_default().push(rule);
        }
    }

    let mut cand_map: BTreeMap<&str, Vec<&DomainRule>> = BTreeMap::new();
    for rule in candidate {
        if rule.pattern.contains('/') == ip_rules {
            cand_map
                .entry(rule.pattern.as_str())
                .or_default()
                .push(rule);
        }
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (pattern, cand_entries) in &cand_map {
        match cur_map.get(pattern) {
            None => added.push((*pattern).to_owned()),
            Some(cur_entries) if cur_entries != cand_entries => {
                modified.push((*pattern).to_owned());
            }
            Some(_) => {}
        }
    }
    for pattern in cur_map.keys() {
        if !cand_map.contains_key(pattern) {
            removed.push((*pattern).to_owned());
        }
    }

    (added, removed, modified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{RiskLevel, RuleAction};
    use adpi_model::StrategyId;

    fn strategy(id: &str, cost: u32) -> StrategyConfig {
        StrategyConfig {
            id: StrategyId::new(id),
            enabled: true,
            risk: RiskLevel::Low,
            cost,
            parameters: BTreeMap::new(),
            steps: None,
            window_size: None,
        }
    }

    fn rule(pattern: &str, action: RuleAction, strategies: &[&str]) -> DomainRule {
        DomainRule {
            pattern: pattern.to_owned(),
            action,
            strategy_candidates: strategies.iter().map(|id| StrategyId::new(*id)).collect(),
            exclusions: Vec::new(),
            group: None,
            no_direct: false,
            quic_action: None,
        }
    }

    fn base_bundle() -> ConfigBundle {
        ConfigBundle {
            service: ServiceConfig::default(),
            domains: vec![
                rule("b.example", RuleAction::Allow, &["s1"]),
                rule("a.example", RuleAction::Allow, &["s1"]),
                rule("10.0.0.0/24", RuleAction::Exclude, &[]),
                rule("192.0.2.0/24", RuleAction::Allow, &["s1"]),
            ],
            strategies: vec![strategy("s2", 20), strategy("s1", 10)],
        }
    }

    #[test]
    fn identical_bundles_produce_empty_diff() {
        let base = base_bundle();
        let diff = diff_bundles(&base, &base);
        assert!(diff.is_empty());
        assert!(!diff.invalidates_learned_state);
    }

    #[test]
    fn reordering_rules_and_strategies_is_a_no_op() {
        let base = base_bundle();
        let mut reordered = base.clone();
        reordered.domains.reverse();
        reordered.strategies.reverse();

        let diff = diff_bundles(&base, &reordered);
        assert!(diff.is_empty());
        assert!(!diff.invalidates_learned_state);
    }

    #[test]
    fn detects_strategy_domain_ip_and_service_changes_sorted() {
        let base = base_bundle();
        let mut candidate = base.clone();

        candidate.service.breaker.failures = 9;
        candidate.service.filter.narrow_inbound = true;

        candidate.strategies.retain(|s| s.id.as_str() != "s2");
        candidate
            .strategies
            .iter_mut()
            .find(|s| s.id.as_str() == "s1")
            .expect("s1 exists")
            .cost = 99;
        candidate.strategies.push(strategy("s_z", 5));
        candidate.strategies.push(strategy("s_a", 5));

        candidate
            .domains
            .retain(|r| r.pattern != "b.example" && r.pattern != "10.0.0.0/24");
        candidate
            .domains
            .iter_mut()
            .find(|r| r.pattern == "a.example")
            .expect("a.example exists")
            .no_direct = true;
        candidate
            .domains
            .iter_mut()
            .find(|r| r.pattern == "192.0.2.0/24")
            .expect("192.0.2.0/24 exists")
            .action = RuleAction::Exclude;
        candidate
            .domains
            .push(rule("z.example", RuleAction::Allow, &["s1"]));
        candidate
            .domains
            .push(rule("c.example", RuleAction::Allow, &["s1"]));
        candidate
            .domains
            .push(rule("198.51.100.0/24", RuleAction::Allow, &["s1"]));
        candidate
            .domains
            .push(rule("100.64.0.0/10", RuleAction::Exclude, &[]));

        let diff = diff_bundles(&base, &candidate);
        assert!(!diff.is_empty());
        assert!(diff.invalidates_learned_state);
        assert_eq!(
            diff.service_changes,
            vec!["breaker.failures", "filter.narrow_inbound"]
        );
        assert_eq!(diff.strategies_added, vec!["s_a", "s_z"]);
        assert_eq!(diff.strategies_removed, vec!["s2"]);
        assert_eq!(diff.strategies_modified, vec!["s1"]);
        assert_eq!(diff.domains_added, vec!["c.example", "z.example"]);
        assert_eq!(diff.domains_removed, vec!["b.example"]);
        assert_eq!(diff.domains_modified, vec!["a.example"]);
        assert_eq!(
            diff.ip_rules_added,
            vec!["100.64.0.0/10", "198.51.100.0/24"]
        );
        assert_eq!(diff.ip_rules_removed, vec!["10.0.0.0/24"]);
        assert_eq!(diff.ip_rules_modified, vec!["192.0.2.0/24"]);
    }

    #[test]
    fn diff_is_deterministic_across_candidate_orderings() {
        let base = base_bundle();
        let mut cand_a = base.clone();
        cand_a
            .domains
            .push(rule("z.example", RuleAction::Allow, &["s1"]));
        cand_a
            .domains
            .push(rule("c.example", RuleAction::Allow, &["s1"]));
        cand_a.strategies.push(strategy("sz", 1));
        cand_a.strategies.push(strategy("sa", 1));

        let mut cand_b = cand_a.clone();
        cand_b.domains.reverse();
        cand_b.strategies.reverse();

        assert_eq!(diff_bundles(&base, &cand_a), diff_bundles(&base, &cand_b));
    }
}
