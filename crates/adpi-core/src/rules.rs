//! Compiled runtime indexes for exact, leading-wildcard and IPv4 CIDR rules.
//!
//! The selector never enumerates DNS names and never scans every rule on the
//! hot path. Exact names live in a [`BTreeMap`], wildcard suffixes in a
//! reverse-label [`BTreeMap`] (the longest matching suffix wins) and IPv4
//! prefixes in a prefix-keyed [`BTreeMap`] (the longest prefix wins, at most
//! 33 probes). Exclusions are compiled into the same indexes, so an exclude
//! removes a candidate regardless of file order.
//!
//! # Synthetic keys for IP rules
//!
//! A flow whose domain is unknown but whose destination IPv4 is known is
//! matched through [`RuleCandidates::candidates_for_ip`]. Its selector state
//! uses one stable synthetic key, `ip-<address>` (for example
//! `ip-203.0.113.7`), so pins, breaker history and status all refer to the
//! same address. The `ip-` prefix is reserved for this purpose: DNS names are
//! never rewritten into it, and status shows the key with its address.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use adpi_model::{DomainName, Ipv4Cidr, StrategyId};

/// Prefix of the synthetic selector key used for IPv4 rule matches.
pub const IP_RULE_KEY_PREFIX: &str = "ip-";

/// Returns the stable synthetic selector key for an IPv4 address.
#[must_use]
pub fn ip_rule_key(ip: Ipv4Addr) -> String {
    format!("{IP_RULE_KEY_PREFIX}{ip}")
}

/// Parses a synthetic selector key back into an IPv4 address.
///
/// Returns None for every ordinary DNS name, so a real domain never selects an
/// IP rule by accident unless the operator configured the reserved `ip-`
/// shape as a literal domain.
#[must_use]
pub fn ip_from_rule_key(domain: &DomainName) -> Option<Ipv4Addr> {
    domain
        .as_str()
        .strip_prefix(IP_RULE_KEY_PREFIX)?
        .parse()
        .ok()
}

/// One per-rule exclusion compiled from an exact or leading-wildcard pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainExclusion {
    /// The domain itself.
    Exact(DomainName),
    /// Strict subdomains of the suffix apex; the apex itself is not matched.
    Subdomains(DomainName),
}

impl DomainExclusion {
    /// Returns true when the exclusion removes `domain`.
    #[must_use]
    pub fn matches(&self, domain: &DomainName) -> bool {
        match self {
            Self::Exact(exact) => exact == domain,
            Self::Subdomains(apex) => domain
                .as_str()
                .strip_suffix(apex.as_str())
                .is_some_and(|prefix| prefix.ends_with('.')),
        }
    }
}

/// One compiled wildcard allow rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuffixRule {
    apex: DomainName,
    candidates: Vec<StrategyId>,
    exclusions: Vec<DomainExclusion>,
}

impl SuffixRule {
    /// Returns the suffix apex this rule was compiled from.
    #[must_use]
    pub fn apex(&self) -> &DomainName {
        &self.apex
    }

    /// Returns the enabled strategy candidates in file order.
    #[must_use]
    pub fn candidates(&self) -> &[StrategyId] {
        &self.candidates
    }

    fn applies_to(&self, domain: &DomainName) -> bool {
        !self
            .exclusions
            .iter()
            .any(|exclusion| exclusion.matches(domain))
    }
}

/// Compiled non-exact rules: wildcard suffixes, IPv4 prefixes and exclusions.
///
/// The exact allow map stays in [`RuleCandidates`] so the existing exact
/// lookup path is unchanged. This index owns every pattern that the exact map
/// cannot express and every exclude pattern that must suppress a candidate at
/// match time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleIndex {
    /// Reverse-label key (`com.example`) -> wildcard rule.
    suffix: BTreeMap<String, SuffixRule>,
    /// Exact exclude rules.
    exact_excludes: BTreeSet<DomainName>,
    /// Reverse-label keys of wildcard exclude rules.
    suffix_excludes: BTreeSet<String>,
    /// (prefix length, masked network) -> candidates.
    ipv4: BTreeMap<(u8, u32), Vec<StrategyId>>,
    /// Excluded IPv4 prefixes, keyed like `ipv4`.
    ipv4_excludes: BTreeSet<(u8, u32)>,
}

impl RuleIndex {
    /// Compiles one wildcard allow rule for `apex` (the part after `*.`).
    ///
    /// A later insertion for the same apex replaces the earlier candidates,
    /// which is the documented "last allow in file order wins per key"
    /// behaviour. The apex itself is never matched; only strict subdomains are.
    pub fn insert_suffix(
        &mut self,
        apex: DomainName,
        candidates: Vec<StrategyId>,
        exclusions: Vec<DomainExclusion>,
    ) {
        let key = suffix_key(apex.as_str());
        self.suffix.insert(
            key,
            SuffixRule {
                apex,
                candidates,
                exclusions,
            },
        );
    }

    /// Adds an exact exclude rule.
    pub fn exclude_exact(&mut self, domain: DomainName) {
        self.exact_excludes.insert(domain);
    }

    /// Adds a wildcard exclude rule for strict subdomains of `apex`.
    pub fn exclude_subdomains(&mut self, apex: DomainName) {
        self.suffix_excludes.insert(suffix_key(apex.as_str()));
    }

    /// Compiles one IPv4 CIDR allow rule.
    ///
    /// A later insertion for the same prefix and network replaces the earlier
    /// candidates; overlapping prefixes of different lengths keep both and the
    /// longest prefix wins at lookup.
    pub fn insert_ipv4(&mut self, cidr: Ipv4Cidr, candidates: Vec<StrategyId>) {
        self.ipv4
            .insert((cidr.prefix(), cidr.network()), candidates);
    }

    /// Adds an IPv4 CIDR exclude rule.
    ///
    /// An exclude wins over every allow that contains the address, regardless
    /// of prefix length or file order.
    pub fn exclude_ipv4(&mut self, cidr: Ipv4Cidr) {
        self.ipv4_excludes.insert((cidr.prefix(), cidr.network()));
    }

    /// Returns the number of wildcard allow rules.
    #[must_use]
    pub fn suffix_count(&self) -> usize {
        self.suffix.len()
    }

    /// Returns the number of IPv4 allow rules.
    #[must_use]
    pub fn ipv4_count(&self) -> usize {
        self.ipv4.len()
    }

    /// Returns true when no suffix, IPv4 or exclude rule is compiled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.suffix.is_empty()
            && self.exact_excludes.is_empty()
            && self.suffix_excludes.is_empty()
            && self.ipv4.is_empty()
            && self.ipv4_excludes.is_empty()
    }

    /// Returns true when an exclude rule removes `domain`.
    ///
    /// A wildcard exclusion matches strict subdomains only, exactly like a
    /// wildcard allow rule.
    #[must_use]
    pub fn is_domain_excluded(&self, domain: &DomainName) -> bool {
        if self.exact_excludes.contains(domain) {
            return true;
        }
        let length = domain.as_str().len();
        let mut key = String::new();
        for label in domain.as_str().rsplit('.') {
            append_label(&mut key, label);
            if key.len() >= length {
                break;
            }
            if self.suffix_excludes.contains(&key) {
                return true;
            }
        }
        false
    }

    /// Returns the candidates of the longest matching wildcard suffix.
    ///
    /// Returns None when no suffix matches or when the matched rule's own
    /// exclusions remove the domain; a shorter suffix is never used as a
    /// fallback, because the longest matching suffix is the selected rule.
    #[must_use]
    pub fn suffix_candidates(&self, domain: &DomainName) -> Option<&[StrategyId]> {
        let length = domain.as_str().len();
        let mut matched = None;
        let mut key = String::new();
        for label in domain.as_str().rsplit('.') {
            append_label(&mut key, label);
            if key.len() >= length {
                break;
            }
            if let Some(rule) = self.suffix.get(&key) {
                matched = Some(rule);
            }
        }
        matched
            .filter(|rule| rule.applies_to(domain))
            .map(|rule| rule.candidates.as_slice())
    }

    /// Returns the candidates of the longest matching IPv4 allow prefix.
    ///
    /// Returns None when an exclude prefix contains `ip` or nothing matches.
    #[must_use]
    pub fn ipv4_candidates(&self, ip: Ipv4Addr) -> Option<&[StrategyId]> {
        let bits = u32::from(ip);
        for prefix in 0..=32 {
            if self
                .ipv4_excludes
                .contains(&(prefix, bits & prefix_mask(prefix)))
            {
                return None;
            }
        }
        for prefix in (0..=32).rev() {
            if let Some(candidates) = self.ipv4.get(&(prefix, bits & prefix_mask(prefix))) {
                return Some(candidates);
            }
        }
        None
    }
}

/// Compiled rules the selector uses for one decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleCandidates {
    exact: BTreeMap<DomainName, Vec<StrategyId>>,
    index: RuleIndex,
}

impl RuleCandidates {
    /// Combines the exact allow map with the suffix/IPv4 index.
    #[must_use]
    pub fn new(exact: BTreeMap<DomainName, Vec<StrategyId>>, index: RuleIndex) -> Self {
        Self { exact, index }
    }

    /// Builds an exact-only rule set; the form used by the compatibility
    /// constructors that predate suffix and IPv4 rules.
    #[must_use]
    pub fn from_exact(exact: BTreeMap<DomainName, Vec<StrategyId>>) -> Self {
        Self {
            exact,
            index: RuleIndex::default(),
        }
    }

    /// Returns the exact allow map.
    #[must_use]
    pub fn exact(&self) -> &BTreeMap<DomainName, Vec<StrategyId>> {
        &self.exact
    }

    /// Returns the suffix/IPv4 index.
    #[must_use]
    pub fn index(&self) -> &RuleIndex {
        &self.index
    }

    /// Returns the candidates for a domain: exact first, then the longest
    /// matching wildcard suffix.
    ///
    /// Any matching exclude rule returns None first, so an exclude always wins
    /// over an allow, independent of file order.
    #[must_use]
    pub fn candidates_for(&self, domain: &DomainName) -> Option<&[StrategyId]> {
        if self.index.is_domain_excluded(domain) {
            return None;
        }
        if let Some(candidates) = self.exact.get(domain) {
            return (!candidates.is_empty()).then_some(candidates.as_slice());
        }
        self.index.suffix_candidates(domain)
    }

    /// Returns the candidates for a destination IPv4 address.
    #[must_use]
    pub fn candidates_for_ip(&self, ip: Ipv4Addr) -> Option<&[StrategyId]> {
        self.index.ipv4_candidates(ip)
    }

    /// Returns the candidates for a selector state key.
    ///
    /// Ordinary domains use the domain indexes; a synthetic `ip-<address>`
    /// key also consults the IPv4 index so status reconciliation keeps state
    /// created by an IP rule.
    #[must_use]
    pub fn candidates_for_rule_key(&self, domain: &DomainName) -> Option<&[StrategyId]> {
        self.candidates_for(domain)
            .or_else(|| ip_from_rule_key(domain).and_then(|ip| self.candidates_for_ip(ip)))
    }

    /// Returns the number of exact allow rules.
    #[must_use]
    pub fn exact_count(&self) -> usize {
        self.exact.len()
    }

    /// Returns the number of wildcard allow rules.
    #[must_use]
    pub fn suffix_count(&self) -> usize {
        self.index.suffix_count()
    }

    /// Returns the number of IPv4 allow rules.
    #[must_use]
    pub fn ipv4_count(&self) -> usize {
        self.index.ipv4_count()
    }
}

impl From<BTreeMap<DomainName, Vec<StrategyId>>> for RuleCandidates {
    fn from(exact: BTreeMap<DomainName, Vec<StrategyId>>) -> Self {
        Self::from_exact(exact)
    }
}

/// Appends one label to a reverse-label key.
///
/// Labels are visited from the right, so `a.b.example.com` builds `com`,
/// then `com.example`, then `com.example.b` and finally
/// `com.example.b.a`. Every intermediate key names one candidate suffix.
fn append_label(key: &mut String, label: &str) {
    if !key.is_empty() {
        key.push('.');
    }
    key.push_str(label);
}

/// Returns the reverse-label key of a suffix apex.
fn suffix_key(apex: &str) -> String {
    let mut key = String::new();
    for label in apex.rsplit('.') {
        append_label(&mut key, label);
    }
    key
}

/// Returns the network mask for a prefix length, host order.
fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use adpi_model::{DomainName, Ipv4Cidr, StrategyId};

    use super::{
        ip_from_rule_key, ip_rule_key, DomainExclusion, RuleCandidates, RuleIndex, SuffixRule,
    };

    fn domain(name: &str) -> DomainName {
        DomainName::parse(name).expect("valid test domain")
    }

    fn strategy(name: &str) -> StrategyId {
        StrategyId::new(name)
    }

    fn candidates(names: &[&str]) -> Vec<StrategyId> {
        names.iter().map(|name| strategy(name)).collect()
    }

    fn exact(entries: &[(&str, &[&str])]) -> BTreeMap<DomainName, Vec<StrategyId>> {
        entries
            .iter()
            .map(|(name, ids)| (domain(name), candidates(ids)))
            .collect()
    }

    fn index() -> RuleIndex {
        let mut index = RuleIndex::default();
        index.insert_suffix(domain("example.com"), candidates(&["long"]), Vec::new());
        index.insert_suffix(domain("b.example.com"), candidates(&["short"]), Vec::new());
        index
    }

    #[test]
    fn wildcard_matches_strict_subdomains_and_longest_suffix_wins() {
        let rules = RuleCandidates::new(exact(&[]), index());

        assert_eq!(
            rules.candidates_for(&domain("a.b.example.com")),
            Some(candidates(&["short"]).as_slice()),
            "the longer suffix must win"
        );
        assert_eq!(
            rules.candidates_for(&domain("a.example.com")),
            Some(candidates(&["long"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for(&domain("example.com")),
            None,
            "a wildcard never matches its bare suffix"
        );
        assert_eq!(rules.candidates_for(&domain("badexample.com")), None);
    }

    #[test]
    fn exact_beats_a_wildcard_suffix() {
        let rules = RuleCandidates::new(exact(&[("a.example.com", &["exact"])]), index());

        assert_eq!(
            rules.candidates_for(&domain("a.example.com")),
            Some(candidates(&["exact"]).as_slice())
        );
    }

    #[test]
    fn excludes_win_over_allows_and_own_exclusions_remove_one_rule() {
        let mut rules_map = exact(&[("kept.example.com", &["exact"])]);
        rules_map.insert(domain("blocked.example.com"), candidates(&["exact"]));

        let mut index = index();
        index.exclude_subdomains(domain("b.example.com"));
        index.exclude_exact(domain("blocked.example.com"));

        let rules = RuleCandidates::new(rules_map, index);
        assert_eq!(rules.candidates_for(&domain("c.b.example.com")), None);
        assert_eq!(rules.candidates_for(&domain("blocked.example.com")), None);
        assert!(rules.candidates_for(&domain("kept.example.com")).is_some());

        let mut index = RuleIndex::default();
        index.insert_suffix(
            domain("example.com"),
            candidates(&["long"]),
            vec![DomainExclusion::Exact(domain("private.example.com"))],
        );
        let rules = RuleCandidates::new(exact(&[]), index);
        assert_eq!(
            rules.candidates_for(&domain("private.example.com")),
            None,
            "the rule's own exclusion removes its candidate"
        );
        assert!(
            rules
                .candidates_for(&domain("public.example.com"))
                .is_some(),
            "the sibling subdomain is unaffected"
        );
        assert_eq!(
            rules.candidates_for(&domain("example.com")),
            None,
            "the apex is still not a wildcard match"
        );
    }

    #[test]
    fn the_last_allow_for_the_same_key_wins() {
        let mut exact = exact(&[("example.com", &["first"])]);
        exact.insert(domain("example.com"), candidates(&["last"]));
        let mut index = RuleIndex::default();
        index.insert_suffix(domain("suffix.example"), candidates(&["first"]), Vec::new());
        index.insert_suffix(domain("suffix.example"), candidates(&["last"]), Vec::new());
        index.insert_ipv4(
            Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
            candidates(&["first"]),
        );
        index.insert_ipv4(
            Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
            candidates(&["last"]),
        );
        let rules = RuleCandidates::new(exact, index);

        assert_eq!(
            rules.candidates_for(&domain("example.com")),
            Some(candidates(&["last"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for(&domain("a.suffix.example")),
            Some(candidates(&["last"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for_ip("203.0.113.7".parse().expect("IPv4")),
            Some(candidates(&["last"]).as_slice())
        );
    }

    #[test]
    fn ipv4_prefix_lookup_is_longest_match_and_excludes_win() {
        let mut index = RuleIndex::default();
        index.insert_ipv4(
            Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
            candidates(&["wide"]),
        );
        index.insert_ipv4(
            Ipv4Cidr::parse("203.0.113.7/32").expect("canonical"),
            candidates(&["host"]),
        );
        index.insert_ipv4(
            Ipv4Cidr::parse("0.0.0.0/0").expect("canonical"),
            candidates(&["any"]),
        );

        let rules = RuleCandidates::new(exact(&[]), index);
        let ip = |text: &str| text.parse::<Ipv4Addr>().expect("valid IPv4");

        assert_eq!(
            rules.candidates_for_ip(ip("203.0.113.7")),
            Some(candidates(&["host"]).as_slice()),
            "/32 wins over /24 and /0"
        );
        assert_eq!(
            rules.candidates_for_ip(ip("203.0.113.8")),
            Some(candidates(&["wide"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for_ip(ip("198.51.100.1")),
            Some(candidates(&["any"]).as_slice()),
            "/0 matches every IPv4 address"
        );

        let mut index = RuleIndex::default();
        index.insert_ipv4(
            Ipv4Cidr::parse("203.0.113.7/32").expect("canonical"),
            candidates(&["host"]),
        );
        index.exclude_ipv4(Ipv4Cidr::parse("0.0.0.0/0").expect("canonical"));
        let rules = RuleCandidates::new(exact(&[]), index);
        assert_eq!(rules.candidates_for_ip(ip("203.0.113.7")), None);
    }

    #[test]
    fn ip_rule_keys_round_trip_and_do_not_parse_as_domains() {
        let ip: Ipv4Addr = "203.0.113.7".parse().expect("valid IPv4");
        let key = domain(&ip_rule_key(ip));
        assert_eq!(ip_from_rule_key(&key), Some(ip));
        assert_eq!(ip_from_rule_key(&domain("example.com")), None);

        let rules = RuleCandidates::new(exact(&[]), {
            let mut index = RuleIndex::default();
            index.insert_ipv4(
                Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
                candidates(&["ip"]),
            );
            index
        });
        assert_eq!(
            rules.candidates_for_rule_key(&domain("ip-203.0.113.7")),
            Some(candidates(&["ip"]).as_slice())
        );
    }

    #[test]
    fn ten_thousand_suffix_and_cidr_rules_stay_correct() {
        let mut index = RuleIndex::default();
        for number in 0..10_000_u32 {
            let apex = domain(&format!("s{number}.example.com"));
            index.insert_suffix(apex, candidates(&["suffix"]), Vec::new());
            let cidr = Ipv4Cidr::parse(&format!("10.{}.{}.0/24", number / 256, number % 256))
                .expect("generated CIDR is canonical");
            index.insert_ipv4(cidr, candidates(&["cidr"]));
        }
        assert_eq!(index.suffix_count(), 10_000);
        assert_eq!(index.ipv4_count(), 10_000);

        let rules = RuleCandidates::new(exact(&[]), index);
        for number in [0_u32, 1, 255, 256, 4_999, 9_999] {
            let prefix = format!("s{number}.example.com");
            assert_eq!(
                rules.candidates_for(&domain(&format!("www.{prefix}"))),
                Some(candidates(&["suffix"]).as_slice()),
                "suffix rule {number} must match"
            );
            assert_eq!(rules.candidates_for(&domain(&prefix)), None);
            let ip = Ipv4Addr::new(10, (number / 256) as u8, (number % 256) as u8, 9);
            assert_eq!(
                rules.candidates_for_ip(ip),
                Some(candidates(&["cidr"]).as_slice()),
                "CIDR rule {number} must match"
            );
            assert_eq!(
                rules.candidates_for_ip(Ipv4Addr::new(10, 255, 255, 9)),
                None,
                "an unrelated address must not match"
            );
        }
    }

    #[test]
    fn suffix_rule_exposes_its_apex_and_candidates() {
        let rule = SuffixRule {
            apex: domain("example.com"),
            candidates: candidates(&["one"]),
            exclusions: Vec::new(),
        };
        assert_eq!(rule.apex().as_str(), "example.com");
        assert_eq!(rule.candidates(), candidates(&["one"]).as_slice());
    }
}
