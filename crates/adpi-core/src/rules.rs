//! Compiled runtime indexes for exact, leading-wildcard and IPv4 CIDR rules.
//!
//! The selector never enumerates DNS names and never scans every rule on the
//! hot path. Exact names live in a [`BTreeMap`], wildcard suffixes in a
//! reverse-label [`BTreeMap`] at compile time and in an arena trie for lookup
//! (the longest matching suffix wins), and IPv4 prefixes in a prefix-keyed
//! [`BTreeMap`] (the longest prefix wins, at most 33 probes). Exclusions are
//! compiled into the same indexes, so an exclude removes a candidate
//! regardless of file order.
//!
//! # Selector state keys
//!
//! A flow whose domain is unknown but whose destination IPv4 is known is
//! matched through [`RuleCandidates::candidates_for_ip`]. Its selector state
//! uses [`RuleKey::Ipv4`], so it can never share a `DomainState` with a real
//! DNS name. In particular, a client-controlled SNI such as
//! `ip-203.0.113.7` is an ordinary [`RuleKey::Domain`] and is matched only
//! by domain rules. The `ip-<address>` string exists solely as a display
//! label for status and audit; it is never parsed back into a state key.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::ops::Range;

use crate::decision::QuicAction;

use adpi_model::{DomainName, Ipv4Cidr, StrategyId};

/// Stable identity of one selector state entry.
///
/// The variant is part of the identity: a domain that happens to look like an
/// IPv4 display label is still [`RuleKey::Domain`], so it never shares
/// scores, breakers, the current strategy or a probe with an IPv4 rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleKey {
    /// State selected by an exact or leading-wildcard domain rule.
    Domain(DomainName),
    /// State selected by an IPv4 CIDR rule.
    Ipv4(Ipv4Addr),
}

impl RuleKey {
    /// Builds a domain key.
    #[must_use]
    pub fn domain(domain: DomainName) -> Self {
        Self::Domain(domain)
    }

    /// Builds an IPv4 key.
    #[must_use]
    pub const fn ipv4(ip: Ipv4Addr) -> Self {
        Self::Ipv4(ip)
    }

    /// Returns the domain, when this key belongs to a domain rule.
    #[must_use]
    pub const fn as_domain(&self) -> Option<&DomainName> {
        match self {
            Self::Domain(domain) => Some(domain),
            Self::Ipv4(_) => None,
        }
    }

    /// Returns the address, when this key belongs to an IPv4 rule.
    #[must_use]
    pub const fn as_ipv4(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Domain(_) => None,
            Self::Ipv4(ip) => Some(*ip),
        }
    }

    /// Returns the display label used by status and audit.
    ///
    /// An IPv4 key renders as `ip-<address>`. The label is display-only: a
    /// real domain may have exactly the same text, and status distinguishes
    /// the two with its additive `ipv4` field.
    #[must_use]
    pub fn display_domain(&self) -> DomainName {
        match self {
            Self::Domain(domain) => domain.clone(),
            Self::Ipv4(ip) => {
                DomainName::parse(&format!("ip-{ip}")).expect("IPv4 display label is a valid name")
            }
        }
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => f.write_str(domain.as_str()),
            Self::Ipv4(ip) => write!(f, "ip-{ip}"),
        }
    }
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

/// One node of an [`ArenaTrie`].
///
/// `label` is the edge label from the parent, stored in the trie's shared
/// `labels` arena. Children are sorted by label, so lookup is a binary search
/// over byte slices and never builds a key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Node {
    label: Range<u32>,
    children: Vec<u32>,
    rule: Option<u32>,
}

/// Label-keyed trie with an arena layout.
///
/// Keys are dotted reverse-label names (`com.example` for `example.com`) and
/// every node is one label. Values live in `rules` and a node references one
/// through `rule`. Lookup compares one label at a time: no `String` is built
/// and nothing is hashed per probe.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ArenaTrie<T> {
    nodes: Vec<Node>,
    labels: Vec<u8>,
    rules: Vec<T>,
}

impl<T> Default for ArenaTrie<T> {
    fn default() -> Self {
        Self {
            nodes: vec![Node::default()],
            labels: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl<T> ArenaTrie<T> {
    /// Builds a trie from entries sorted by key.
    ///
    /// Callers pass a [`BTreeMap`] or [`BTreeSet`] iterator, so consecutive
    /// keys usually share a prefix and the path stack only pops back to it.
    /// Sharing is an optimisation, not a requirement: `-` sorts before the
    /// `.` separator, so a sibling label may appear between two keys of the
    /// same prefix and every child is looked up before it is created.
    fn build<'a>(entries: impl IntoIterator<Item = (&'a str, T)>) -> Self {
        let mut trie = Self::default();
        let mut previous: Vec<&'a str> = Vec::new();
        let mut path: Vec<u32> = vec![0];
        for (key, value) in entries {
            let labels: Vec<&'a str> = key.split('.').collect();
            let common = previous
                .iter()
                .zip(&labels)
                .take_while(|(left, right)| left == right)
                .count();
            path.truncate(common + 1);
            for label in &labels[common..] {
                let parent = *path.last().expect("the root is always on the path");
                let child = trie.child_or_insert(parent, label.as_bytes());
                path.push(child);
            }
            let node = *path.last().expect("every key has at least one label");
            trie.nodes[node as usize].rule = Some(trie.rules.len() as u32);
            trie.rules.push(value);
            previous = labels;
        }
        trie
    }

    /// Returns the child of `parent` labelled `label`, creating it in sorted
    /// position when absent.
    fn child_or_insert(&mut self, parent: u32, label: &[u8]) -> u32 {
        let position = {
            let node = &self.nodes[parent as usize];
            node.children.binary_search_by(|child| {
                self.label_bytes(&self.nodes[*child as usize].label)
                    .cmp(label)
            })
        };
        match position {
            Ok(position) => self.nodes[parent as usize].children[position],
            Err(position) => {
                let start = self.labels.len() as u32;
                self.labels.extend_from_slice(label);
                let end = self.labels.len() as u32;
                let child = self.nodes.len() as u32;
                self.nodes.push(Node {
                    label: start..end,
                    children: Vec::new(),
                    rule: None,
                });
                self.nodes[parent as usize].children.insert(position, child);
                child
            }
        }
    }

    /// Returns the bytes of one edge label.
    fn label_bytes(&self, label: &Range<u32>) -> &[u8] {
        &self.labels[label.start as usize..label.end as usize]
    }

    /// Returns the child of `node` reached by exactly `label`, if any.
    fn child(&self, node: u32, label: &[u8]) -> Option<u32> {
        let node = &self.nodes[node as usize];
        node.children
            .binary_search_by(|child| {
                self.label_bytes(&self.nodes[*child as usize].label)
                    .cmp(label)
            })
            .ok()
            .map(|position| node.children[position])
    }

    /// Returns the value of the deepest rule that is a proper suffix of
    /// `domain`.
    ///
    /// The domain's own node is never a match: a wildcard applies to strict
    /// subdomains only. A missing child stops the walk because no longer
    /// suffix can exist without it, while an already matched shorter suffix
    /// is kept.
    fn lookup(&self, domain: &DomainName) -> Option<&T> {
        let bytes = domain.as_str().as_bytes();
        let mut end = bytes.len();
        let mut node = 0;
        let mut matched = None;
        while let Some(dot) = bytes[..end].iter().rposition(|byte| *byte == b'.') {
            let Some(child) = self.child(node, &bytes[dot + 1..end]) else {
                break;
            };
            node = child;
            if let Some(rule) = self.nodes[node as usize].rule {
                matched = Some(&self.rules[rule as usize]);
            }
            end = dot;
        }
        matched
    }
}

/// Compiled non-exact rules: wildcard suffixes, IPv4 prefixes and exclusions.
///
/// The exact allow map stays in [`RuleCandidates`] so the existing exact
/// lookup path is unchanged. This index owns every pattern that the exact map
/// cannot express and every exclude pattern that must suppress a candidate at
/// match time. The suffix maps are the compile-time representation and the
/// map-based lookup below stays as the reference implementation;
/// [`RuleCandidates::new`] builds the hot-path arena trie from them.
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
    /// Bitmask of prefix lengths present in `ipv4` (bits 0..=32).
    ipv4_prefixes: u64,
    /// Excluded IPv4 prefixes, keyed like `ipv4`.
    ipv4_excludes: BTreeSet<(u8, u32)>,
    /// Bitmask of prefix lengths present in `ipv4_excludes` (bits 0..=32).
    ipv4_exclude_prefixes: u64,
    /// Exact domain -> canonical zone group key.
    exact_groups: BTreeMap<DomainName, DomainName>,
    /// Reverse-label suffix key -> canonical zone group key.
    suffix_groups: BTreeMap<String, DomainName>,
    /// Canonical zone group key -> compiled strategy candidates.
    group_candidates: BTreeMap<DomainName, Vec<StrategyId>>,
    /// Exact domains where selector fallback must not downgrade to direct.
    no_direct_exact: BTreeSet<DomainName>,
    /// Reverse-label suffix keys where selector fallback must not downgrade to direct.
    no_direct_suffixes: BTreeSet<String>,
    /// Exact domains with an explicit per-domain QUIC action override.
    exact_quic_actions: BTreeMap<DomainName, QuicAction>,
    /// Reverse-label suffix keys with an explicit per-domain QUIC action override.
    suffix_quic_actions: BTreeMap<String, QuicAction>,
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
        let prefix = cidr.prefix();
        if prefix <= 32 {
            self.ipv4_prefixes |= 1u64 << prefix;
        }
        self.ipv4.insert((prefix, cidr.network()), candidates);
    }

    /// Adds an IPv4 CIDR exclude rule.
    ///
    /// An exclude wins over every allow that contains the address, regardless
    /// of prefix length or file order.
    pub fn exclude_ipv4(&mut self, cidr: Ipv4Cidr) {
        let prefix = cidr.prefix();
        if prefix <= 32 {
            self.ipv4_exclude_prefixes |= 1u64 << prefix;
        }
        self.ipv4_excludes.insert((prefix, cidr.network()));
    }

    /// Assigns an exact domain rule to a shared zone group key.
    pub fn insert_exact_group(
        &mut self,
        domain: DomainName,
        group_key: DomainName,
        candidates: Vec<StrategyId>,
    ) {
        if self.no_direct_exact.contains(&domain) {
            self.no_direct_exact.insert(group_key.clone());
        }
        self.exact_groups.insert(domain, group_key.clone());
        if !candidates.is_empty() {
            self.group_candidates.insert(group_key, candidates);
        }
    }

    /// Assigns a wildcard suffix rule (`*.apex`) to a shared zone group key.
    ///
    /// Matching strict subdomains resolve to `group_key` via
    /// [`RuleCandidates::group_for`] / [`RuleCandidates::rule_key_for`], so they
    /// share selector state, scores, and circuit breakers.
    pub fn insert_suffix_group(
        &mut self,
        apex: DomainName,
        group_key: DomainName,
        candidates: Vec<StrategyId>,
    ) {
        let key = suffix_key(apex.as_str());
        if self.no_direct_suffixes.contains(&key) {
            self.no_direct_exact.insert(group_key.clone());
        }
        self.suffix_groups.insert(key, group_key.clone());
        if !candidates.is_empty() {
            self.group_candidates.insert(group_key, candidates);
        }
    }

    /// Marks an exact domain (or canonical zone group key) as `no_direct`.
    ///
    /// Fail-open on malformed packets or runtime errors still applies. If this
    /// domain belongs to a zone group, the group key is also marked `no_direct`.
    pub fn mark_no_direct_exact(&mut self, domain: DomainName) {
        if let Some(group_key) = self.exact_groups.get(&domain).cloned() {
            self.no_direct_exact.insert(group_key);
        }
        self.no_direct_exact.insert(domain);
    }

    /// Marks strict subdomains of `apex` as `no_direct`.
    ///
    /// If `apex` belongs to a zone group, the group key is also marked
    /// `no_direct` regardless of whether the group name is a subdomain of `apex`.
    pub fn mark_no_direct_suffix(&mut self, apex: DomainName) {
        let key = suffix_key(apex.as_str());
        if let Some(group_key) = self.suffix_groups.get(&key).cloned() {
            self.no_direct_exact.insert(group_key);
        }
        self.no_direct_suffixes.insert(key);
    }

    /// Assigns an explicit per-domain QUIC action override for an exact domain.
    pub fn set_quic_action_exact(&mut self, domain: DomainName, action: QuicAction) {
        self.exact_quic_actions.insert(domain, action);
    }

    /// Assigns an explicit per-domain QUIC action override for strict subdomains of `apex`.
    pub fn set_quic_action_suffix(&mut self, apex: DomainName, action: QuicAction) {
        self.suffix_quic_actions
            .insert(suffix_key(apex.as_str()), action);
    }

    /// Returns the number of configured zone group keys.
    #[must_use]
    pub fn group_count(&self) -> usize {
        self.group_candidates.len()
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

    /// Returns whether any IPv4 exclusion covers this address, even without an allow.
    #[must_use]
    pub fn is_ipv4_excluded(&self, ip: Ipv4Addr) -> bool {
        let bits = u32::from(ip);
        let mut excludes = self.ipv4_exclude_prefixes;
        while excludes != 0 {
            let prefix = excludes.trailing_zeros() as u8;
            excludes &= excludes - 1;
            if self
                .ipv4_excludes
                .contains(&(prefix, bits & prefix_mask(prefix)))
            {
                return true;
            }
        }
        false
    }

    /// Returns the candidates of the longest matching IPv4 allow prefix.
    ///
    /// Returns None when an exclude prefix contains `ip` or nothing matches.
    #[must_use]
    pub fn ipv4_candidates(&self, ip: Ipv4Addr) -> Option<&[StrategyId]> {
        if self.ipv4_prefixes == 0 || self.is_ipv4_excluded(ip) {
            return None;
        }
        let bits = u32::from(ip);
        let mut allows = self.ipv4_prefixes;
        while allows != 0 {
            let prefix = (63 - allows.leading_zeros()) as u8;
            allows &= !(1u64 << prefix);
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
    /// Hot-path trie for the wildcard suffix allows in `index`.
    suffix: ArenaTrie<SuffixRule>,
    /// Hot-path trie for the wildcard suffix excludes in `index`.
    suffix_excludes: ArenaTrie<()>,
    /// Hot-path trie for wildcard zone group assignments in `index`.
    suffix_groups: ArenaTrie<DomainName>,
    /// Hot-path trie for wildcard `no_direct` rules in `index`.
    no_direct_suffixes: ArenaTrie<()>,
    /// Hot-path trie for wildcard per-domain QUIC action overrides in `index`.
    suffix_quic_actions: ArenaTrie<QuicAction>,
}

impl RuleCandidates {
    /// Combines the exact allow map with the suffix/IPv4 index.
    ///
    /// The suffix tries are built once here, so a lookup only walks labels and
    /// never allocates or hashes a growing key.
    #[must_use]
    pub fn new(exact: BTreeMap<DomainName, Vec<StrategyId>>, index: RuleIndex) -> Self {
        let suffix = ArenaTrie::build(
            index
                .suffix
                .iter()
                .map(|(key, rule)| (key.as_str(), rule.clone())),
        );
        let suffix_excludes =
            ArenaTrie::build(index.suffix_excludes.iter().map(|key| (key.as_str(), ())));
        let suffix_groups = ArenaTrie::build(
            index
                .suffix_groups
                .iter()
                .map(|(key, group)| (key.as_str(), group.clone())),
        );
        let no_direct_suffixes = ArenaTrie::build(
            index
                .no_direct_suffixes
                .iter()
                .map(|key| (key.as_str(), ())),
        );
        let suffix_quic_actions = ArenaTrie::build(
            index
                .suffix_quic_actions
                .iter()
                .map(|(key, action)| (key.as_str(), *action)),
        );
        Self {
            exact,
            index,
            suffix,
            suffix_excludes,
            suffix_groups,
            no_direct_suffixes,
            suffix_quic_actions,
        }
    }

    /// Builds an exact-only rule set; the form used by the compatibility
    /// constructors that predate suffix and IPv4 rules.
    #[must_use]
    pub fn from_exact(exact: BTreeMap<DomainName, Vec<StrategyId>>) -> Self {
        Self {
            exact,
            ..Self::default()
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
        if self.is_domain_excluded(domain) {
            return None;
        }
        if let Some(candidates) = self.exact.get(domain) {
            return (!candidates.is_empty()).then_some(candidates.as_slice());
        }
        if let Some(candidates) = self
            .suffix
            .lookup(domain)
            .filter(|rule| rule.applies_to(domain))
            .map(|rule| rule.candidates.as_slice())
        {
            return Some(candidates);
        }
        self.index
            .group_candidates
            .get(domain)
            .filter(|candidates| !candidates.is_empty())
            .map(Vec::as_slice)
    }

    /// Returns the shared zone group key for `domain`, if any (and not excluded).
    #[must_use]
    pub fn group_for(&self, domain: &DomainName) -> Option<&DomainName> {
        if self.is_domain_excluded(domain) {
            return None;
        }
        if let Some(group) = self.index.exact_groups.get(domain) {
            return Some(group);
        }
        if self.exact.contains_key(domain) {
            return None;
        }
        if self
            .suffix
            .lookup(domain)
            .is_some_and(|rule| !rule.applies_to(domain))
        {
            return None;
        }
        self.suffix_groups.lookup(domain)
    }

    /// Resolves `domain` to its selector state key, folding grouped subdomains
    /// into their shared zone key (for example `*.discord.media` ->
    /// `group.discord.media`).
    #[must_use]
    pub fn rule_key_for(&self, domain: &DomainName) -> RuleKey {
        if let Some(group) = self.group_for(domain) {
            RuleKey::Domain(group.clone())
        } else {
            RuleKey::Domain(domain.clone())
        }
    }

    /// Returns true when `domain` (or its zone group) forbids downgrading to
    /// direct passthrough during strategy selection.
    ///
    /// Exclude rules always win over `no_direct`.
    #[must_use]
    pub fn is_no_direct(&self, domain: &DomainName) -> bool {
        if self.is_domain_excluded(domain) {
            return false;
        }
        if self.index.no_direct_exact.contains(domain) {
            return true;
        }
        if self.exact.contains_key(domain) {
            return self
                .group_for(domain)
                .is_some_and(|group| self.index.no_direct_exact.contains(group));
        }
        if self
            .suffix
            .lookup(domain)
            .is_some_and(|rule| !rule.applies_to(domain))
        {
            return false;
        }
        if self.no_direct_suffixes.lookup(domain).is_some() {
            return true;
        }
        if let Some(group) = self.group_for(domain) {
            return self.index.no_direct_exact.contains(group);
        }
        false
    }

    /// Returns true when a [`RuleKey`] forbids downgrading to direct passthrough.
    #[must_use]
    pub fn is_rule_key_no_direct(&self, key: &RuleKey) -> bool {
        match key {
            RuleKey::Domain(domain) => self.is_no_direct(domain),
            RuleKey::Ipv4(_) => false,
        }
    }

    /// Returns the explicit per-domain QUIC action override for `domain`, if any.
    ///
    /// Exclude rules always return `None`. An exact allow rule without an
    /// override returns `None` instead of inheriting a wildcard suffix override.
    #[must_use]
    pub fn quic_action_for(&self, domain: &DomainName) -> Option<QuicAction> {
        if self.is_domain_excluded(domain) {
            return None;
        }
        if let Some(action) = self.index.exact_quic_actions.get(domain).copied() {
            return Some(action);
        }
        if self.exact.contains_key(domain) {
            return None;
        }
        if self
            .suffix
            .lookup(domain)
            .is_some_and(|rule| !rule.applies_to(domain))
        {
            return None;
        }
        self.suffix_quic_actions.lookup(domain).copied()
    }

    /// Returns true when an exact or wildcard exclude removes `domain`.
    ///
    /// Mirrors [`RuleIndex::is_domain_excluded`] without building a key.
    fn is_domain_excluded(&self, domain: &DomainName) -> bool {
        self.index.exact_excludes.contains(domain) || self.suffix_excludes.lookup(domain).is_some()
    }

    /// Returns the candidates for a destination IPv4 address.
    #[must_use]
    pub fn candidates_for_ip(&self, ip: Ipv4Addr) -> Option<&[StrategyId]> {
        self.index.ipv4_candidates(ip)
    }

    /// Returns the candidates for a selector state key.
    ///
    /// The key variant selects the index: [`RuleKey::Domain`] uses exact and
    /// wildcard rules, [`RuleKey::Ipv4`] uses the CIDR index. A domain that
    /// looks like an IP display label is therefore never matched by an IPv4
    /// rule.
    #[must_use]
    pub fn candidates_for_rule_key(&self, key: &RuleKey) -> Option<&[StrategyId]> {
        match key {
            RuleKey::Domain(domain) => self.candidates_for(domain),
            RuleKey::Ipv4(ip) => self.candidates_for_ip(*ip),
        }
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

/// Builds a canonical zone group [`DomainName`] from an apex or group label
/// (for example `discord.media` or `*.discord.media` -> `group.discord.media`).
#[must_use]
pub fn zone_group_domain(apex_or_group: &str) -> Option<DomainName> {
    let trimmed = apex_or_group
        .trim()
        .strip_prefix("*.")
        .unwrap_or(apex_or_group.trim());
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized.starts_with("group.") {
        DomainName::parse(&normalized).ok()
    } else {
        DomainName::parse(&format!("group.{normalized}")).ok()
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

    use super::{DomainExclusion, RuleCandidates, RuleIndex, RuleKey, SuffixRule};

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
    fn ip_keys_never_share_candidates_with_ip_shaped_domains() {
        let ip: Ipv4Addr = "203.0.113.7".parse().expect("valid IPv4");
        let ip_shaped = domain("ip-203.0.113.7");

        let rules = RuleCandidates::new(exact(&[]), {
            let mut index = RuleIndex::default();
            index.insert_ipv4(
                Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
                candidates(&["ip"]),
            );
            index
        });
        assert_eq!(
            rules.candidates_for_rule_key(&RuleKey::Ipv4(ip)),
            Some(candidates(&["ip"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for_rule_key(&RuleKey::Domain(ip_shaped.clone())),
            None,
            "an IPv4 display-shaped domain must not reach the CIDR index"
        );
        assert_eq!(RuleKey::Ipv4(ip).display_domain(), ip_shaped);
        assert_eq!(RuleKey::Ipv4(ip).as_ipv4(), Some(ip));
        assert!(RuleKey::Domain(ip_shaped.clone()).as_ipv4().is_none());
        assert_eq!(
            RuleKey::Domain(ip_shaped.clone()).as_domain(),
            Some(&ip_shaped)
        );

        let exact_rules = RuleCandidates::new(
            exact(&[("ip-203.0.113.7", &["domain"])]),
            RuleIndex::default(),
        );
        assert_eq!(
            exact_rules.candidates_for_rule_key(&RuleKey::Domain(ip_shaped)),
            Some(candidates(&["domain"]).as_slice())
        );
        assert_eq!(
            exact_rules.candidates_for_rule_key(&RuleKey::Ipv4(ip)),
            None,
            "the domain rule must not decide an IPv4 key"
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

    /// Deterministic xorshift for generated rule sets and domains.
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut value = self.0;
            value ^= value << 13;
            value ^= value >> 7;
            value ^= value << 17;
            self.0 = value;
            value
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next_u64() % bound as u64) as usize
        }

        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len())]
        }
    }

    /// Pre-trie lookup used as the differential oracle.
    ///
    /// [`RuleIndex`] still keeps the map-based implementation, so the test
    /// compares the arena trie against the exact code it replaced instead of a
    /// reimplementation.
    fn reference_candidates(
        exact: &BTreeMap<DomainName, Vec<StrategyId>>,
        index: &RuleIndex,
        domain: &DomainName,
    ) -> Option<Vec<StrategyId>> {
        if index.is_domain_excluded(domain) {
            return None;
        }
        if let Some(candidates) = exact.get(domain) {
            return (!candidates.is_empty()).then(|| candidates.clone());
        }
        index
            .suffix_candidates(domain)
            .map(|candidates| candidates.to_vec())
    }

    #[test]
    fn trie_orders_sibling_labels_that_contain_a_hyphen() {
        let mut index = RuleIndex::default();
        // BTreeMap order is "com.a-b" before "com.a.x", so the "a" child is
        // appended after "a-b" and must still be found.
        index.insert_suffix(domain("a-b.com"), candidates(&["hyphen"]), Vec::new());
        index.insert_suffix(domain("x.a.com"), candidates(&["nested"]), Vec::new());
        let rules = RuleCandidates::new(exact(&[]), index);

        assert_eq!(
            rules.candidates_for(&domain("q.a-b.com")),
            Some(candidates(&["hyphen"]).as_slice())
        );
        assert_eq!(
            rules.candidates_for(&domain("q.x.a.com")),
            Some(candidates(&["nested"]).as_slice())
        );
    }

    #[test]
    fn arena_trie_matches_the_reference_lookup_on_random_rule_sets() {
        let labels = [
            "a", "b", "c", "www", "api", "cdn", "a-b", "x1", "example", "com", "net", "org", "co",
            "uk", "test", "s0", "s1",
        ];
        let mut rng = Rng(0x5eed_1234_abcd_ef01);
        let mut domains: Vec<DomainName> = Vec::new();
        for _ in 0..3_000 {
            let mut name = String::new();
            for index in 0..=rng.below(5) {
                if index > 0 {
                    name.push('.');
                }
                name.push_str(rng.pick(&labels));
            }
            domains.push(DomainName::parse(&name).expect("generated domain is valid"));
        }
        for name in [
            "example.com",
            "a.example.com",
            "localhost",
            "a-b.com",
            "com",
        ] {
            domains.push(domain(name));
        }

        for round in 0..20 {
            let mut exact = BTreeMap::new();
            let mut index = RuleIndex::default();
            for number in 0..40 {
                let apex = domains[rng.below(domains.len())].clone();
                let mut exclusions = Vec::new();
                if rng.below(4) == 0 {
                    let excluded = domains[rng.below(domains.len())].clone();
                    exclusions.push(if rng.below(2) == 0 {
                        DomainExclusion::Exact(excluded)
                    } else {
                        DomainExclusion::Subdomains(excluded)
                    });
                }
                let id = format!("s{round}-{number}");
                let candidate_ids = if rng.below(16) == 0 {
                    Vec::new()
                } else {
                    candidates(&[id.as_str()])
                };
                index.insert_suffix(apex, candidate_ids, exclusions);
                if rng.below(8) == 0 {
                    let duplicate = domains[rng.below(domains.len())].clone();
                    let id = format!("s{round}-{number}-again");
                    index.insert_suffix(duplicate, candidates(&[id.as_str()]), Vec::new());
                }
            }
            for number in 0..30 {
                let id = format!("e{round}-{number}");
                exact.insert(
                    domains[rng.below(domains.len())].clone(),
                    candidates(&[id.as_str()]),
                );
            }
            for _ in 0..10 {
                index.exclude_exact(domains[rng.below(domains.len())].clone());
                index.exclude_subdomains(domains[rng.below(domains.len())].clone());
            }
            index.insert_ipv4(
                Ipv4Cidr::parse("203.0.113.0/24").expect("canonical"),
                candidates(&["ip"]),
            );

            let rules = RuleCandidates::new(exact.clone(), index.clone());
            for domain in &domains {
                assert_eq!(
                    rules.is_domain_excluded(domain),
                    index.is_domain_excluded(domain),
                    "round {round}, domain {domain}, exclusion"
                );
                assert_eq!(
                    rules
                        .candidates_for(domain)
                        .map(|candidates| candidates.to_vec()),
                    reference_candidates(&exact, &index, domain),
                    "round {round}, domain {domain}"
                );
            }
        }
    }

    #[test]
    fn zone_group_folds_subdomains_into_shared_rule_key_and_tracks_no_direct() {
        use super::zone_group_domain;
        let group_key = zone_group_domain("*.discord.media").expect("valid zone group");
        assert_eq!(group_key.as_str(), "group.discord.media");
        assert_eq!(
            zone_group_domain("group.discord.media")
                .expect("idempotent")
                .as_str(),
            "group.discord.media"
        );

        let mut index = RuleIndex::default();
        let apex = domain("discord.media");
        let strats = candidates(&["voice_a", "voice_b"]);
        index.insert_suffix(apex.clone(), strats.clone(), Vec::new());
        index.insert_suffix_group(apex.clone(), group_key.clone(), strats.clone());
        index.mark_no_direct_suffix(apex.clone());
        index.mark_no_direct_exact(domain("gateway.discord.gg"));
        index.exclude_exact(domain("excluded.discord.media"));

        let rules = RuleCandidates::new(exact(&[]), index);
        assert_eq!(rules.index().group_count(), 1);

        let sub1 = domain("c-fra1-01.discord.media");
        let sub2 = domain("finland2.discord.media");
        let k1 = rules.rule_key_for(&sub1);
        let k2 = rules.rule_key_for(&sub2);
        assert_eq!(k1, RuleKey::Domain(group_key.clone()));
        assert_eq!(k1, k2);
        assert_eq!(rules.candidates_for_rule_key(&k1), Some(strats.as_slice()));
        assert!(rules.is_no_direct(&sub1));
        assert!(rules.is_rule_key_no_direct(&k1));
        assert!(rules.is_no_direct(&domain("gateway.discord.gg")));
        assert!(!rules.is_no_direct(&domain("example.com")));

        // Excluded subdomain keeps its own key, returns no group, and exclude wins over no_direct.
        let excluded = domain("excluded.discord.media");
        assert_eq!(rules.group_for(&excluded), None);
        assert_eq!(
            rules.rule_key_for(&excluded),
            RuleKey::Domain(excluded.clone())
        );
        assert!(!rules.is_no_direct(&excluded));

        // Arbitrary group key (not a subdomain of the suffix) still inherits no_direct.
        let arbitrary_group = zone_group_domain("voice").expect("valid group");
        assert_eq!(arbitrary_group.as_str(), "group.voice");
        let mut idx2 = RuleIndex::default();
        let apex2 = domain("media.example");
        idx2.insert_suffix(apex2.clone(), strats.clone(), Vec::new());
        idx2.insert_suffix_group(apex2.clone(), arbitrary_group.clone(), strats.clone());
        idx2.mark_no_direct_suffix(apex2);
        let rules2 = RuleCandidates::new(exact(&[]), idx2);
        let sub = domain("eu1.media.example");
        let gk = rules2.rule_key_for(&sub);
        assert_eq!(gk, RuleKey::Domain(arbitrary_group));
        assert!(rules2.is_no_direct(&sub));
        assert!(rules2.is_rule_key_no_direct(&gk));
        assert_eq!(rules2.candidates_for_rule_key(&gk), Some(strats.as_slice()));
    }
}
