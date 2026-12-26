//! Offline compilation of base and optional user domain documents.
use crate::{
    adaptive::{AdaptiveEngine, FlowOutcome},
    error::MacError,
    metrics::{MetricsSnapshot, MetricsStore},
    profile::{evaluate_strategy_support, BackendMode, MacProfile},
};
use adpi_config::schema::{parse_user_domains, RuleAction, MAX_CONFIG_FILE_BYTES};
use adpi_core::rules::{DomainExclusion, RuleCandidates, RuleIndex};
use adpi_model::{DomainName, Ipv4Cidr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, RwLock},
};

/// No production transformations are available in the lab backend.
pub struct Policy(RuleCandidates);

/// One consistent profile and rule generation.
pub struct Snapshot {
    /// Per-store publication sequence, starting at one.
    pub generation: u64,
    /// Validated limits.
    pub profile: MacProfile,
    /// Compiled domain rules.
    pub policy: Policy,
}

/// Numeric slot counters for one store across all rule generations.
/// Reads are independent during concurrent updates. Reconcile after workers drain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SlotMetrics {
    /// Leases currently held.
    pub active: u64,
    /// Highest occupancy since store creation.
    pub peak: u64,
    /// Successful reservations, including slots returned immediately by the policy gate.
    pub acquired: u64,
    /// Capacity returned by FlowLease::drop.
    pub released: u64,
    /// Attempts declined specifically because the current limit was reached.
    pub full: u64,
}

#[derive(Default)]
struct Slots {
    active: AtomicUsize,
    peak: AtomicUsize,
    acquired: AtomicU64,
    released: AtomicU64,
    full: AtomicU64,
}

/// In-flight readers retain their generation on reload.
pub struct Store {
    current: RwLock<Arc<Snapshot>>,
    slots: Arc<Slots>,
    metrics: Arc<MetricsStore>,
    adaptive: Arc<AdaptiveEngine>,
}

/// One occupied slot. Dropping it releases capacity even after a reload.
#[must_use]
pub struct FlowLease {
    snapshot: Arc<Snapshot>,
    slots: Arc<Slots>,
}

impl FlowLease {
    /// Policy and limits pinned at admission.
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        self.slots.active.fetch_sub(1, Ordering::Relaxed);
        self.slots.released.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
fn invalid() -> MacError {
    MacError::Validation("invalid domain rule".into())
}
fn domain(s: &str) -> Result<DomainName, MacError> {
    DomainName::parse(s).map_err(|_| invalid())
}
fn exclusion(s: &str) -> Result<DomainExclusion, MacError> {
    match s.strip_prefix("*.") {
        Some(apex) => domain(apex).map(DomainExclusion::Subdomains),
        None => domain(s).map(DomainExclusion::Exact),
    }
}
impl Policy {
    /// Compile one bounded, versioned TOML document.
    pub fn parse(raw: &str) -> Result<Self, MacError> {
        Self::with_user(raw, None)
    }

    /// User patterns replace matching canonical base patterns, as in ConfigBundle.
    pub fn with_user(raw: &str, user: Option<&str>) -> Result<Self, MacError> {
        fn parse_document(input: &str) -> Result<adpi_config::schema::DomainsFile, MacError> {
            if input.len() as u64 > MAX_CONFIG_FILE_BYTES {
                return Err(invalid());
            }
            parse_user_domains(input).map_err(MacError::from_config)
        }
        let mut rules = parse_document(raw)?.rules;
        if let Some(user) = user {
            let custom = parse_document(user)?.rules;
            let overrides: BTreeSet<_> = custom.iter().map(|r| r.pattern.as_str()).collect();
            rules.retain(|r| !overrides.contains(r.pattern.as_str()));
            rules.extend(custom);
        }
        let mut exact = BTreeMap::new();
        let mut index = RuleIndex::default();
        for r in rules {
            let deny = r.action == RuleAction::Exclude;
            let ids = r.strategy_candidates;
            if (deny && !r.exclusions.is_empty())
                || (!deny && ids.is_empty())
                || ids.iter().any(|id| id.as_str().trim().is_empty())
            {
                return Err(invalid());
            }
            if let Some(s) = r.pattern.strip_prefix("*.") {
                if deny {
                    index.exclude_subdomains(domain(s)?)
                } else {
                    index.insert_suffix(
                        domain(s)?,
                        ids,
                        r.exclusions
                            .iter()
                            .map(|s| exclusion(s))
                            .collect::<Result<_, _>>()?,
                    );
                }
            } else if r.pattern.contains('/') {
                if !r.exclusions.is_empty() {
                    return Err(invalid());
                }
                let cidr = Ipv4Cidr::parse(&r.pattern).map_err(|_| invalid())?;
                if deny {
                    index.exclude_ipv4(cidr)
                } else {
                    index.insert_ipv4(cidr, ids)
                }
            } else {
                let name = domain(&r.pattern)?;
                if deny {
                    index.exclude_exact(name)
                } else if !r
                    .exclusions
                    .iter()
                    .map(|s| exclusion(s))
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .any(|e| e.matches(&name))
                {
                    exact.insert(name, ids);
                }
            }
        }
        Ok(Self(RuleCandidates::new(exact, index)))
    }
    /// Explain direct routing using capability-aware checks.
    /// Imported identifiers never authorize unsupported packet transformations.
    pub fn reason(&self, host: &str) -> &'static str {
        self.reason_for_mode(host, BackendMode::LocalConnectProxy)
    }

    /// Explain routing for a specific [`BackendMode`].
    pub fn reason_for_mode(&self, host: &str, mode: BackendMode) -> &'static str {
        let ids = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if self.0.index().is_ipv4_excluded(ip) => return "excluded",
            Ok(IpAddr::V4(ip)) => self.0.candidates_for_ip(ip),
            Ok(IpAddr::V6(_)) => return "unmatched",
            Err(_) => {
                let Ok(name) = domain(host) else {
                    return "invalid";
                };
                if self.0.index().is_domain_excluded(&name) {
                    return "excluded";
                }
                self.0.candidates_for(&name)
            }
        };
        match ids {
            Some(list)
                if list
                    .iter()
                    .any(|id| !evaluate_strategy_support(mode, id.as_str()).supported) =>
            {
                "unsupported"
            }
            Some(_) => "direct",
            None => "unmatched",
        }
    }

    /// Collect all distinct unsupported strategy IDs referenced by compiled rules.
    #[must_use]
    pub fn collect_unsupported_strategies(
        &self,
        raw_rules: &str,
        mode: BackendMode,
    ) -> Vec<String> {
        let Ok(parsed) = parse_user_domains(raw_rules) else {
            return Vec::new();
        };
        let mut unsupported = BTreeSet::new();
        for rule in parsed.rules {
            if rule.action == RuleAction::Exclude {
                continue;
            }
            for id in rule.strategy_candidates {
                if !evaluate_strategy_support(mode, id.as_str()).supported {
                    unsupported.insert(id.as_str().to_owned());
                }
            }
        }
        unsupported.into_iter().collect()
    }
}
impl Snapshot {
    fn build(profile: &str, rules: &str, user: Option<&str>) -> Result<Self, MacError> {
        Ok(Self {
            generation: 1,
            profile: MacProfile::from_toml(profile)?,
            policy: Policy::with_user(rules, user)?,
        })
    }
}
fn poisoned<T>(_: T) -> MacError {
    MacError::Runtime("policy lock unavailable".into())
}
impl Store {
    /// Validate both documents before publishing.
    pub fn new(profile: &str, rules: &str) -> Result<Self, MacError> {
        Ok(Self {
            current: RwLock::new(Arc::new(Snapshot::build(profile, rules, None)?)),
            slots: Arc::default(),
            metrics: Arc::default(),
            adaptive: Arc::default(),
        })
    }

    /// Record one policy decision in local structured metrics.
    pub fn record_decision(&self, reason: &str) {
        self.metrics.record_decision(reason);
    }

    /// Record aggregate bytes forwarded in each direction.
    pub fn record_bytes(&self, upstream: u64, downstream: u64) {
        self.metrics.record_bytes(upstream, downstream);
    }

    /// Select the best Tier 0 strategy for `host` using current policy and
    /// per-domain passive failover breakers.
    #[must_use]
    pub fn select_strategy_for_host(&self, host: &str, now: Duration) -> &'static str {
        let Ok(snapshot) = self.current.read().map(|guard| Arc::clone(&guard)) else {
            return "direct";
        };
        let is_loopback = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let reason = snapshot.policy.reason(host);
        let matched_for_bypass = !is_loopback && matches!(reason, "unsupported" | "direct");
        self.adaptive
            .select_for_domain(host, matched_for_bypass, now)
    }

    /// Record a passive per-domain flow outcome in both metrics and the
    /// per-domain adaptive breaker.
    ///
    /// # Errors
    ///
    /// Returns a runtime error if the adaptive lock is poisoned.
    pub fn record_domain_outcome(
        &self,
        host: &str,
        strategy_id: &str,
        outcome: FlowOutcome,
        now: Duration,
    ) -> Result<bool, MacError> {
        self.metrics.record_outcome(outcome);
        self.adaptive
            .record_domain_outcome(host, strategy_id, outcome, now)
    }

    /// Record a passive flow outcome in both metrics and adaptive breaker.
    ///
    /// Neutral outcomes (`Cancelled`, `PathChanged`, `Indeterminate`) and
    /// `DnsFailure` never open the breaker.
    pub fn record_outcome(
        &self,
        strategy_id: &str,
        outcome: FlowOutcome,
        now: Duration,
    ) -> Result<bool, MacError> {
        self.metrics.record_outcome(outcome);
        self.adaptive.record_outcome(strategy_id, outcome, now)
    }

    /// Access the adaptive engine attached to this store.
    #[must_use]
    pub fn adaptive(&self) -> &AdaptiveEngine {
        &self.adaptive
    }

    /// Access the atomic metrics store.
    #[must_use]
    pub fn metrics_store(&self) -> &MetricsStore {
        &self.metrics
    }

    /// Capture a complete redaction-safe structured metrics snapshot.
    #[must_use]
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let generation = self.current.read().map(|snap| snap.generation).unwrap_or(0);
        self.metrics.snapshot(generation, self.slot_metrics())
    }

    /// Reserve without queuing. None means leave the flow with the system.
    pub fn try_reserve(&self) -> Result<Option<FlowLease>, MacError> {
        // Keep the generation stable until the slot has been counted.
        let current = self.current.read().map_err(poisoned)?;
        let limit = current.profile.limits.max_pending_flows;
        let mut count = self.active_flows();
        loop {
            if count >= limit {
                self.slots.full.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            match self.slots.active.compare_exchange_weak(
                count,
                count + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => count = observed,
            }
        }
        self.slots.peak.fetch_max(count + 1, Ordering::Relaxed);
        self.slots.acquired.fetch_add(1, Ordering::Relaxed);
        Ok(Some(FlowLease {
            snapshot: Arc::clone(&current),
            slots: self.slots.clone(),
        }))
    }

    /// Active slots across all generations of this store.
    pub fn active_flows(&self) -> usize {
        self.slots.active.load(Ordering::Relaxed)
    }

    /// Fixed-size local metrics. No policy data or flow identifiers are retained.
    pub fn slot_metrics(&self) -> SlotMetrics {
        SlotMetrics {
            active: self.active_flows() as u64,
            peak: self.slots.peak.load(Ordering::Relaxed) as u64,
            acquired: self.slots.acquired.load(Ordering::Relaxed),
            released: self.slots.released.load(Ordering::Relaxed),
            full: self.slots.full.load(Ordering::Relaxed),
        }
    }

    /// Replace both documents together only after successful compilation.
    pub fn reload(&self, profile: &str, rules: &str) -> Result<(), MacError> {
        self.reload_with_user(profile, rules, None)
    }
    /// Atomically publish the validated profile and merged rules.
    pub fn reload_with_user(
        &self,
        profile: &str,
        rules: &str,
        user: Option<&str>,
    ) -> Result<(), MacError> {
        let next = Snapshot::build(profile, rules, user).inspect_err(|_| {
            self.metrics.record_reload_rejected();
        })?;
        let mut next = next;
        let mut current = self.current.write().map_err(poisoned)?;
        next.generation = current
            .generation
            .checked_add(1)
            .ok_or_else(|| MacError::Runtime("generation exhausted".into()))?;
        let previous = std::mem::replace(&mut *current, Arc::new(next));
        self.metrics.record_reload_committed();
        drop(current);
        drop(previous);
        Ok(())
    }
    /// Take a consistent read handle.
    pub fn snapshot(&self) -> Result<Arc<Snapshot>, MacError> {
        Ok(self.current.read().map_err(poisoned)?.clone())
    }
}
